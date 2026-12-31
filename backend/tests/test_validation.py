import base64
import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.ai_service import (
    evaluate_model_compatibility,
    evaluate_model_safety,
    parse_structured_ai_analysis,
    validate_loopback_url,
)
from app.main import app, validate_public_target
from app.software_scanner import scan_code_text, scan_software_archive


def make_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buf.getvalue()


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("HACKEND_DB", str(tmp_path / "test_unified.db"))
    return TestClient(app)


def test_software_archive_detects_secrets_and_manifests():
    archive = make_zip(
        {
            "src/app.py": 'API_KEY = "this-is-a-long-test-secret"\nrequests.get(url, verify=False)\n',
            "requirements.txt": "fastapi>=0.115.0\n",
        }
    )
    res = scan_software_archive("sample.zip", archive)
    assert res["file_count"] == 2
    assert {"file": "requirements.txt", "type": "requirements.txt"} in res["dependency_manifests"]
    rules = {f["rule_id"] for f in res["findings"]}
    assert "VULN-SECRET-01" in rules
    assert "VULN-TLS-01" in rules


def test_software_archive_rejects_non_zip_and_bad_zip():
    with pytest.raises(ValueError, match=r"\.zip"):
        scan_software_archive("malware.exe", b"mz")
    with pytest.raises(ValueError, match="valid ZIP"):
        scan_software_archive("source.zip", b"not-a-zip")


def test_software_archive_flags_traversal_and_never_executes(tmp_path):
    marker = tmp_path / "executed.txt"
    archive = make_zip(
        {
            "../outside.py": "print('x')",
            "payload.py": f"open({str(marker)!r}, 'w').write('ran')",
        }
    )
    res = scan_software_archive("source.zip", archive)
    assert any(f["rule_id"] == "unsafe-archive-path" for f in res["findings"])
    assert not marker.exists()


def test_software_zip_endpoint_multipart_and_json(client):
    archive = make_zip({"index.ts": 'const q = "SELECT * FROM users WHERE id=" + uid;\n'})
    # Multipart upload
    resp = client.post(
        "/api/software-scans",
        files={"file": ("demo.zip", archive, "application/zip")},
        data={"authorized": "true"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["summary"]["critical"] == 1
    assert data["findings"][0]["rule_id"] == "VULN-SQL-01"

    # JSON base64 upload
    resp_json = client.post(
        "/api/software-scans",
        json={
            "filename": "demo.zip",
            "content_base64": base64.b64encode(archive).decode("ascii"),
            "authorized": True,
        },
    )
    assert resp_json.status_code == 200
    assert resp_json.json()["summary"]["critical"] == 1

    # Unauthorized rejected
    unauth = client.post(
        "/api/software-scans",
        files={"file": ("demo.zip", archive, "application/zip")},
        data={"authorized": "false"},
    )
    assert unauth.status_code == 403


def test_vulnerability_lab_targets_and_code_scan(client):
    targets_resp = client.get("/api/lab/targets")
    assert targets_resp.status_code == 200
    targets = targets_resp.json()["targets"]
    assert len(targets) == 4

    for target in targets:
        scan_resp = client.post(
            "/api/scans/code",
            json={
                "target_id": target["id"],
                "name": target["name"],
                "filename": target["filename"],
                "code": target["code"],
                "authorized": True,
            },
        )
        assert scan_resp.status_code == 200
        payload = scan_resp.json()
        assert payload["summary"]["total"] >= target["expected_issue_count"]
        assert all(
            finding["assessment_status"] == "potential_vulnerability"
            for finding in payload["findings"]
            if finding["confidence"].startswith("Heuristic")
        )


def test_uploaded_source_files_scan(client):
    unauthorized = client.post(
        "/api/scans/files",
        json={"files": [{"filename": "src/app.py", "code": "print('hello')"}]},
    )
    assert unauthorized.status_code == 403

    response = client.post(
        "/api/scans/files",
        json={
            "name": "Sample project",
            "authorized": True,
            "files": [
                {"filename": "src/app.js", "code": "element.innerHTML = userInput;"},
                {"filename": "src/safe.py", "code": "print('hello')"},
            ],
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["file_count"] == 2
    assert data["scanned_files"] == ["src/app.js", "src/safe.py"]
    assert data["findings"][0]["assessment_status"] == "potential_vulnerability"

    unsafe_path = client.post(
        "/api/scans/files",
        json={
            "authorized": True,
            "files": [{"filename": "../outside.py", "code": "print('hello')"}],
        },
    )
    assert unsafe_path.status_code == 400

    unsupported = client.post(
        "/api/scans/files",
        json={
            "authorized": True,
            "files": [{"filename": "payload.exe", "code": "not source"}],
        },
    )
    assert unsupported.status_code == 400


def test_code_scanner_rules():
    code = """
    const html = `<div/>`;
    el.innerHTML = userText;
    crypto.createHash('md5').update(pw);
    const tok = Math.random().toString(36);
    """
    findings = scan_code_text("app.js", code)
    rules = {f["rule_id"] for f in findings}
    assert {"VULN-HTML-01", "VULN-HASH-01", "VULN-RAND-01"}.issubset(rules)


def test_ai_loopback_validation_and_structured_parsing():
    assert validate_loopback_url("http://127.0.0.1:11434/") == "http://127.0.0.1:11434"
    assert validate_loopback_url("http://localhost:11434") == "http://localhost:11434"
    with pytest.raises(ValueError):
        validate_loopback_url("https://evil.example.com:11434")

    valid_json = parse_structured_ai_analysis(
        '```json\n{"summary":"Parameterized SQL prevents injection.","severity":"Critical","risk_hypothesis":"Attacker controls query.","remediation_steps":["Use ? placeholders"],"confidence":"High"}\n```',
        "qwen2.5-coder:3b",
    )
    assert valid_json["validated_json"] is True
    assert valid_json["severity"] == "Critical"

    translated = parse_structured_ai_analysis(
        '{"what_detected":"Missing CSP header.","why_it_matters":"Browsers lack a policy restricting resource loads.",'
        '"summary":"The response omitted CSP.","severity":"Medium","remediation_steps":["Set a restrictive CSP"],'
        '"confidence":"High"}',
        "qwen2.5-coder:3b",
    )
    assert translated["what_detected"] == "Missing CSP header."
    assert translated["why_it_matters"].startswith("Browsers lack")

    invalid_json = parse_structured_ai_analysis("Plain text note without JSON", "llama3.2:3b")
    assert invalid_json["validated_json"] is False


def test_ai_explain_and_finding_analysis_endpoints(client, monkeypatch):
    scan_resp = client.post(
        "/api/scans/code",
        json={
            "name": "Auth Sample",
            "filename": "auth.ts",
            "code": 'const q = "SELECT * FROM users WHERE name = " + user;',
            "authorized": True,
        },
    )
    assert scan_resp.status_code == 200
    scan_id = scan_resp.json()["id"]
    finding = scan_resp.json()["findings"][0]

    async def fake_explain(record, **kwargs):
        return {
            "model": "qwen2.5-coder:3b",
            "explanation": "## Executive Summary\nUse parameterized queries.",
            "latency_ms": 120.0,
            "tokens_per_second": 45.0,
        }

    async def fake_analyze_finding(f, **kwargs):
        return {
            "summary": "SQL concatenation risk confirmed.",
            "severity": "Critical",
            "risk_hypothesis": "Input alters SQL syntax.",
            "exploitation_path": "Crafted username alters WHERE clause.",
            "remediation_steps": ["Use prepared statements"],
            "confidence": "High",
            "validated_json": True,
            "analyzed_by_model": "qwen2.5-coder:3b",
        }

    monkeypatch.setattr("app.main.explain_scan_with_ollama", fake_explain)
    monkeypatch.setattr("app.main.analyze_single_finding_with_ollama", fake_analyze_finding)

    exp_resp = client.post("/api/ai/explain", json={"scan_id": scan_id})
    assert exp_resp.status_code == 200
    assert "parameterized queries" in exp_resp.json()["explanation"]

    af_resp = client.post(
        "/api/ai/analyze-finding",
        json={"scan_id": scan_id, "finding_id": finding["id"], "finding": finding},
    )
    assert af_resp.status_code == 200
    assert af_resp.json()["validated_json"] is True

    # Confirm persisted in SQLite scan detail
    detail = client.get(f"/api/scans/{scan_id}").json()
    assert "parameterized queries" in detail["ai_analysis"]
    assert detail["findings"][0]["ai_hypothesis"]["validated_json"] is True


def test_validation_rejects_non_public():
    with pytest.raises(Exception):
        validate_public_target("http://192.168.1.1")


def test_hf_safety_audit_and_system_compatibility(client):
    sys_resp = client.get("/api/system/compatibility")
    assert sys_resp.status_code == 200
    sys_info = sys_resp.json()["system"]
    assert sys_info["cpu_cores"] >= 1

    # System compatibility classification
    fake_hw = {"ram_total_gb": 16.0, "ram_available_gb": 8.0, "gpu_name": None, "gpu_vram_gb": None}
    small_fit = evaluate_model_compatibility(fake_hw, "3B", True)
    assert small_fit["status"] == "Supported"
    assert small_fit["supported"] is True

    tight_fit = evaluate_model_compatibility(fake_hw, "14B", True)
    assert tight_fit["status"] == "Tight Fit"
    assert tight_fit["supported"] is True

    too_big = evaluate_model_compatibility(fake_hw, "70B", True)
    assert too_big["status"] == "Not Supported"
    assert too_big["supported"] is False

    # Model safety audit: pickle-only + custom .py vs GGUF safe
    risky_audit = evaluate_model_safety(
        "untrusted/bad-model",
        [{"rfilename": "pytorch_model.bin"}, {"rfilename": "modeling_custom.py"}],
        set(),
        None,
        False,
        12,
    )
    assert risky_audit["risk_level"] == "High"
    assert risky_audit["has_pickle_weights"] is True
    assert risky_audit["has_custom_python"] is True

    safe_audit = evaluate_model_safety(
        "Qwen/Qwen2.5-Coder-3B-Instruct-GGUF",
        [{"rfilename": "qwen2.5-coder-3b-instruct-q4_k_m.gguf"}],
        {"GGUF"},
        "apache-2.0",
        False,
        50000,
    )
    assert safe_audit["risk_level"] == "Low"
    assert safe_audit["safe_to_pull_gguf"] is True


def test_software_archive_extracts_parsed_dependencies():
    archive = make_zip(
        {
            "requirements.txt": "fastapi==0.115.0\nrequests==2.31.0\n",
            "package.json": '{"dependencies":{"lodash":"^4.17.21"}}',
        }
    )
    res = scan_software_archive("deps.zip", archive)
    names = {(d["ecosystem"], d["name"], d["version"]) for d in res["parsed_dependencies"]}
    assert ("PyPI", "fastapi", "0.115.0") in names
    assert ("PyPI", "requests", "2.31.0") in names
    assert ("npm", "lodash", "4.17.21") in names
