from pathlib import Path
import httpx
import pytest
from fastapi.testclient import TestClient

from app.intelligence import (
    PageSignals,
    _analyze_security_headers,
    _detect_waf,
    _parse_cookies,
    _parse_security_txt,
    evaluate_website_findings,
)
from app.main import app, validate_public_target


@pytest.fixture
def isolated_client(tmp_path, monkeypatch):
    monkeypatch.setenv("HACKEND_DB", str(tmp_path / "test_hackend.db"))
    return TestClient(app)


def test_page_signals_extracts_public_page_metadata():
    parser = PageSignals()
    parser.feed("""
      <html><head><title>Example site</title>
      <meta name="description" content="A test page">
      <script src="https://cdn.example.net/app.js"></script>
      </head><body><a href="/about">About</a></body></html>
    """)
    assert "".join(parser.title_text).strip() == "Example site"
    assert any(x.get("name") == "description" for x in parser.meta)
    assert "https://cdn.example.net/app.js" in parser.scripts
    assert "/about" in parser.links


def test_waf_csp_hsts_cookie_and_findings_evaluation():
    headers = {
        "server": "cloudflare",
        "cf-ray": "abc123",
        "content-security-policy": "default-src 'self'; script-src 'unsafe-inline' *",
        "strict-transport-security": "max-age=3600",
        "referrer-policy": "unsafe-url",
        "set-cookie": "session=xyz; HttpOnly",
    }
    response = httpx.Response(
        200,
        headers=[
            ("server", "cloudflare"),
            ("cf-ray", "abc123"),
            ("content-security-policy", headers["content-security-policy"]),
            ("strict-transport-security", headers["strict-transport-security"]),
            ("referrer-policy", headers["referrer-policy"]),
            ("set-cookie", "session=xyz; HttpOnly"),
        ],
        request=httpx.Request("GET", "https://example.com"),
    )
    waf = _detect_waf({k.lower(): v for k, v in response.headers.items()}, response.headers.get_list("set-cookie"))
    assert waf["has_waf"] is True
    assert "Cloudflare" in waf["detected"]

    sec = _analyze_security_headers({k.lower(): v for k, v in response.headers.items()}, "https")
    assert sec["hsts"]["preload_compatible"] is False
    assert any("unsafe-inline" in i["title"] for i in sec["csp_issues"])

    cookies = _parse_cookies(response.headers.get_list("set-cookie"), True)
    assert cookies["count"] == 1
    assert "Secure" in cookies["items"][0]["missing_flags"]
    assert "SameSite" in cookies["items"][0]["missing_flags"]

    intel = {
        "security_headers": sec,
        "cookies": cookies,
        "ssl_certificate": {"days_until_expiry": 5, "version": "TLSv1.3"},
        "dns_records": {"available": True},
        "dns_security": {"dnssec_ds_present": False, "caa_records": []},
        "email_security": {"mx": ["10 mx.google.com"], "spf": [], "dmarc": []},
        "mixed_content": {"active": ["http://cdn.example.com/script.js"], "passive": [], "forms": []},
        "external_scripts_without_sri": ["https://cdn.example.net/lib.js"],
        "security_txt": {"present": False},
    }
    findings = evaluate_website_findings("https://example.com", response, intel)
    rules = {f["rule_id"] for f in findings}
    assert "WEB-HDR-03" in rules  # missing X-Content-Type-Options
    assert "WEB-HDR-04" in rules  # missing X-Frame-Options / frame-ancestors
    assert "WEB-TLS-04" in rules  # cert expiring in 5 days
    assert "WEB-MAIL-01" in rules  # missing SPF
    assert "WEB-PRIV-01" in rules  # active mixed content


def test_website_finding_includes_cors_disclosure_and_guided_fix():
    response = httpx.Response(
        200,
        headers={
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
            "x-aspnet-version": "4.8",
        },
        request=httpx.Request("GET", "https://example.com"),
    )
    findings = evaluate_website_findings(
        "https://example.com",
        response,
        {"security_headers": {}, "cookies": {"items": []}},
    )
    by_rule = {item["rule_id"]: item for item in findings}
    assert by_rule["WEB-CORS-01"]["severity"] == "Medium"
    assert by_rule["WEB-DISC-03"]["severity"] == "Low"
    assert by_rule["WEB-HDR-01"]["configuration_example"].startswith("add_header")
    assert by_rule["WEB-HDR-01"]["documentation_url"].startswith("https://")


def test_website_scan_comparison_tracks_findings_and_configuration(isolated_client, monkeypatch):
    calls = 0

    async def fake_scan(url: str, include_external_osint: bool = False):
        nonlocal calls
        calls += 1
        old = calls == 1
        repeated = {
            "rule_id": "WEB-HDR-01",
            "title": "Missing Content-Security-Policy",
            "category": "Security Headers",
            "severity": "Medium",
            "source": "Headers",
            "asset": "example.com",
            "detail": "CSP missing",
            "fix": "Add a policy",
            "configuration_example": "add_header CSP",
            "documentation_url": "https://example.test/docs",
        }
        changed = {
            "rule_id": "WEB-HDR-02" if old else "WEB-HDR-03",
            "title": "Old header finding" if old else "New header finding",
            "category": "Security Headers",
            "severity": "Low",
            "source": "Headers",
            "asset": "example.com",
            "detail": "Header changed",
            "fix": "Configure header",
        }
        return {
            "scan_type": "website",
            "target": url,
            "checks": {"https": True, "csp": not old},
            "findings": [repeated, changed],
            "intelligence": {
                "security_headers": {"matrix": {"content-security-policy": not old}},
                "cors_policy": {"allow_origin": None, "allow_credentials": False},
                "cookies": {"items": []},
            },
        }

    monkeypatch.setattr("app.main.validate_public_target", lambda url: None)
    monkeypatch.setattr("app.main.perform_website_scan", fake_scan)

    first = isolated_client.post("/api/scan", json={"url": "https://example.com", "authorized": True})
    second = isolated_client.post("/api/scan", json={"url": "https://example.com", "authorized": True})
    assert first.status_code == second.status_code == 200
    assert second.json()["findings"][0]["configuration_example"] == "add_header CSP"

    comparison = isolated_client.get(f"/api/scans/{second.json()['id']}/comparison")
    assert comparison.status_code == 200
    result = comparison.json()
    assert result["has_baseline"] is True
    assert [item["title"] for item in result["newly_detected"]] == ["New header finding"]
    assert [item["title"] for item in result["resolved"]] == ["Old header finding"]
    assert [item["title"] for item in result["repeated"]] == ["Missing Content-Security-Policy"]
    assert any(item["setting"] == "check:csp" for item in result["configuration_changes"])


def test_security_txt_parser():
    parsed = _parse_security_txt("Contact: mailto:sec@example.com\nExpires: 2027-01-01T00:00:00Z\n")
    assert parsed["present"] is True
    assert parsed["fields"]["Contact"] == "mailto:sec@example.com"


def test_health_endpoint(isolated_client):
    response = isolated_client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_reject_localhost():
    with pytest.raises(Exception):
        validate_public_target("http://localhost")


def test_reject_private_ip():
    with pytest.raises(Exception):
        validate_public_target("http://127.0.0.1:8080")


def test_reject_non_http_scheme():
    with pytest.raises(Exception):
        validate_public_target("file:///etc/passwd")


def test_website_scan_requires_authorization(isolated_client):
    resp = isolated_client.post("/api/scan", json={"url": "https://example.com", "authorized": False})
    assert resp.status_code == 403


def test_website_scan_persistence_findings_status_and_reports(isolated_client, monkeypatch):
    async def fake_scan(url: str, include_external_osint: bool = False):
        return {
            "scan_type": "website",
            "target": url,
            "final_url": url,
            "status_code": 200,
            "latency_ms": 42.5,
            "server_ip": "93.184.216.34",
            "content_type": "text/html",
            "headers_count": 6,
            "checks": {"https": True, "csp": False, "hsts": True, "x_frame": True},
            "findings": [
                {
                    "rule_id": "WEB-HDR-01",
                    "title": "Missing Content-Security-Policy",
                    "category": "Security Headers",
                    "severity": "Medium",
                    "source": "Headers",
                    "asset": "example.com",
                    "detail": "CSP header was not observed.",
                    "fix": "Define a strict Content-Security-Policy.",
                    "evidence": "Header 'content-security-policy' absent",
                }
            ],
            "intelligence": {"tech_stack": ["Nginx"]},
        }

    monkeypatch.setattr("app.main.validate_public_target", lambda u: None)
    monkeypatch.setattr("app.main.perform_website_scan", fake_scan)

    resp = isolated_client.post("/api/scan", json={"url": "https://example.com/", "authorized": True})
    assert resp.status_code == 200
    body = resp.json()
    scan_id = body["id"]
    assert body["summary"]["medium"] == 1
    assert len(body["findings"]) == 1
    assert body["findings"][0]["assessment_status"] == "confirmed_observation"
    finding_id = body["findings"][0]["id"]

    # Update finding status in SQLite
    patch_resp = isolated_client.patch(f"/api/findings/{finding_id}", json={"status": "Reviewing"})
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "Reviewing"

    # Query SQLite findings list
    f_resp = isolated_client.get("/api/findings", params={"status": "Reviewing"})
    assert f_resp.status_code == 200
    assert len(f_resp.json()["items"]) == 1

    # Export PDF, JSON, and Markdown
    pdf_resp = isolated_client.get(f"/api/reports/{scan_id}.pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF")

    json_resp = isolated_client.get(f"/api/reports/{scan_id}.json")
    assert json_resp.status_code == 200
    assert json_resp.json()["scan_id"] == scan_id

    md_resp = isolated_client.get(f"/api/reports/{scan_id}.md")
    assert md_resp.status_code == 200
    assert "Missing Content-Security-Policy" in md_resp.text
    assert "Confirmed observation" in md_resp.text
    assert "exploitability not established" in md_resp.text

    # Delete scan cascades to findings
    del_resp = isolated_client.delete(f"/api/scans/{scan_id}")
    assert del_resp.status_code == 200
    assert isolated_client.get(f"/api/scans/{scan_id}").status_code == 404


def test_threat_study_lab_catalog_and_custom_threats(isolated_client):
    resp = isolated_client.get("/api/lab/threats")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["threats"]) >= 10
    assert "WEB-HDR-01" in body["rule_to_threat"]
    for t in body["threats"]:
        assert t["name"]
        assert t["simple_description"]
        assert t["threat_proof"]
        assert t["fix_summary"]

    # Create a new emerging common threat in SQLite
    create_resp = isolated_client.post(
        "/api/lab/threats",
        json={
            "name": "Open Redirect in Login Callback",
            "category": "Common & Emerging Threats",
            "severity": "Medium",
            "simple_description": "Attackers change the next= URL so users leave your site after logging in.",
            "threat_proof": "GET /login?next=https://evil.test -> 302 Location: https://evil.test",
            "fix_summary": "Only allow relative paths starting with '/' or domains in an allowlist.",
            "fix_snippet": "if not url.startswith('/'): raise ValueError('Invalid redirect')",
            "cwe_id": "CWE-601",
            "owasp_category": "A01:2021 Broken Access Control",
        },
    )
    assert create_resp.status_code == 200
    created = create_resp.json()
    assert created["is_custom"] is True

    after_list = isolated_client.get("/api/lab/threats").json()["threats"]
    assert any(item["id"] == created["id"] for item in after_list)

    del_resp = isolated_client.delete(f"/api/lab/threats/{created['db_id']}")
    assert del_resp.status_code == 200


def test_cve_correlation_and_mocked_nvd_and_osv(isolated_client, monkeypatch):
    # Create a lab scan so findings exist for CWE correlation
    scan_resp = isolated_client.post(
        "/api/scans/code",
        json={
            "name": "SQL Test",
            "filename": "db.ts",
            "code": 'const q = "SELECT * FROM users WHERE name = " + user;',
            "authorized": True,
        },
    )
    assert scan_resp.status_code == 200
    scan_id = scan_resp.json()["id"]

    corr = isolated_client.get("/api/cve/correlate", params={"scan_id": scan_id})
    assert corr.status_code == 200
    cwes = {m["cwe"] for m in corr.json()["cwe_mappings"]}
    assert "CWE-89" in cwes

    async def fake_nvd(query: str, limit: int = 8):
        return {
            "source": "NIST NVD API 2.0",
            "query": query,
            "total_results": 1,
            "items": [
                {
                    "id": "CVE-2024-0001",
                    "cvss_score": 8.6,
                    "severity": "High",
                    "cwes": ["CWE-89"],
                    "description": "Sample SQL injection advisory.",
                    "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
                }
            ],
        }

    async def fake_osv(packages: list[dict]):
        return {
            "source": "OSV.dev",
            "results": [
                {
                    "name": packages[0]["name"],
                    "version": packages[0].get("version"),
                    "ecosystem": packages[0]["ecosystem"],
                    "vuln_count": 1,
                    "vulns": [{"id": "GHSA-1234", "summary": "Sample advisory", "url": "https://osv.dev/vulnerability/GHSA-1234"}],
                }
            ],
        }

    monkeypatch.setattr("app.main.search_nvd_cves", fake_nvd)
    monkeypatch.setattr("app.main.query_osv_dependencies", fake_osv)

    nvd_resp = isolated_client.post("/api/cve/search", json={"query": "SQL injection", "limit": 5})
    assert nvd_resp.status_code == 200
    assert nvd_resp.json()["items"][0]["id"] == "CVE-2024-0001"

    osv_resp = isolated_client.post(
        "/api/cve/osv",
        json={"packages": [{"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"}]},
    )
    assert osv_resp.status_code == 200
    assert osv_resp.json()["results"][0]["vuln_count"] == 1
