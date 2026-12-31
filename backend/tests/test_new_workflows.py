import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.software_scanner import VULNERABILITY_LAB_TARGETS, scan_code_text


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("HACKEND_DB", str(tmp_path / "workflow.db"))
    monkeypatch.setenv("HACKEND_PROJECTS_DIR", str(tmp_path / "projects"))
    return TestClient(app)


def _create_project(client: TestClient) -> dict:
    response = client.post(
        "/api/projects",
        json={
            "name": "Sample project",
            "authorized": True,
            "files": [
                {"filename": "src/app.py", "code": "value = eval(user_input)\n"},
                {"filename": "README.md", "code": "ignored"},
            ],
        },
    )
    assert response.status_code == 400
    valid = client.post(
        "/api/projects",
        json={
            "name": "Sample project",
            "authorized": True,
            "files": [{"filename": "src/app.py", "code": "value = eval(user_input)\n"}],
        },
    )
    assert valid.status_code == 200
    return valid.json()


def test_managed_project_upload_scan_and_path_guards(client):
    unauthorized = client.post(
        "/api/projects",
        json={"name": "No auth", "files": [{"filename": "app.py", "code": "print('x')"}]},
    )
    assert unauthorized.status_code == 403

    project = _create_project(client)
    listed = client.get("/api/projects").json()["items"]
    assert listed[0]["id"] == project["id"]

    file_response = client.get(f"/api/projects/{project['id']}/file", params={"path": "src/app.py"})
    assert file_response.status_code == 200
    assert "eval(user_input)" in file_response.json()["content"]
    assert client.get(f"/api/projects/{project['id']}/file", params={"path": "../outside.py"}).status_code == 400
    assert client.post(f"/api/projects/{project['id']}/scan", json={}).status_code == 403

    scan = client.post(f"/api/projects/{project['id']}/scan", json={"authorized": True})
    assert scan.status_code == 200
    assert scan.json()["project_id"] == project["id"]
    assert scan.json()["findings"][0]["assessment_status"] == "potential_vulnerability"


def test_managed_project_patch_requires_fresh_review_and_can_revert(client):
    project = _create_project(client)
    path = f"/api/projects/{project['id']}/patches"
    payload = {
        "file_path": "src/app.py",
        "original_content": "value = eval(user_input)\n",
        "proposed_content": "value = str(user_input)\n",
        "explanation": "Replace dynamic evaluation with a non-executing conversion.",
    }
    stale = {**payload, "original_content": "stale"}
    assert client.post(path, json=stale).status_code == 409

    proposal = client.post(path, json=payload)
    assert proposal.status_code == 200
    patch_id = proposal.json()["id"]
    applied = client.post(f"{path}/{patch_id}/approve")
    assert applied.status_code == 200
    assert applied.json()["status"] == "approved"
    current = client.get(f"/api/projects/{project['id']}/file", params={"path": "src/app.py"})
    assert current.json()["content"] == payload["proposed_content"]

    reverted = client.post(f"{path}/{patch_id}/revert")
    assert reverted.status_code == 200
    assert reverted.json()["status"] == "reverted"
    assert client.get(f"/api/projects/{project['id']}/file", params={"path": "src/app.py"}).json()["content"] == payload["original_content"]
    assert client.post(f"{path}/{patch_id}/revert").status_code == 409


def test_project_zip_rejects_traversal_without_writing_outside(client, tmp_path):
    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, "w") as archive:
        archive.writestr("../outside.py", "print('not extracted')")
        archive.writestr("src/app.py", "print('safe')")

    response = client.post(
        "/api/projects/zip",
        files={"file": ("sample.zip", archive_buffer.getvalue(), "application/zip")},
        data={"name": "Zip project", "authorized": "true"},
    )
    assert response.status_code == 400
    assert not (tmp_path / "outside.py").exists()
    assert client.get("/api/projects").json()["items"] == []


def test_ai_role_assignments_validate_loopback_and_route_analysis(client, monkeypatch):
    external = client.post(
        "/api/ai/roles/security_analyst",
        json={"provider_type": "custom", "base_url": "https://example.com", "model_id": "remote"},
    )
    assert external.status_code == 400

    saved = client.post(
        "/api/ai/roles/security_analyst",
        json={"provider_type": "custom", "base_url": "http://127.0.0.1:1234", "model_id": "local-model"},
    )
    assert saved.status_code == 200

    captured = {}

    async def fake_analyze(finding, **kwargs):
        captured.update(kwargs)
        return {
            "summary": "Reviewed locally.",
            "analyzed_by_model": kwargs["model"],
            "raw_response": "{}",
            "latency_ms": 8,
            "tokens_per_second": 10,
        }

    monkeypatch.setattr("app.main.analyze_single_finding_with_ollama", fake_analyze)
    analyzed = client.post(
        "/api/ai/analyze-finding",
        json={"role": "security_analyst", "finding": {"title": "Static match"}},
    )
    assert analyzed.status_code == 200
    assert captured["provider_type"] == "custom"
    assert captured["base_url"] == "http://127.0.0.1:1234"
    assert captured["model"] == "local-model"


def test_model_benchmark_logs_metrics_and_uses_lab_ground_truth(client, monkeypatch):
    async def fake_inference(**kwargs):
        prompt = kwargs["messages"][1]["content"]
        target = next(item for item in VULNERABILITY_LAB_TARGETS if f"Sample name: {item['name']}" in prompt)
        ids = [
            finding["rule_id"]
            for finding in scan_code_text(target["filename"], target["code"])
        ]
        return {
            "content": json.dumps({"finding_rule_ids": ids}),
            "latency_ms": 12,
            "tokens_per_second": 20,
        }

    monkeypatch.setattr("app.ai_benchmark.run_inference_chat", fake_inference)
    result = client.post(
        "/api/ai/benchmarks",
        json={
            "provider_type": "ollama",
            "base_url": "http://127.0.0.1:11434",
            "model_id": "test-model",
        },
    )
    assert result.status_code == 200
    assert result.json()["detection_accuracy_pct"] == 100
    assert result.json()["false_positive_rate_pct"] == 0
    assert result.json()["json_reliability_pct"] == 100
    assert len(result.json()["evaluations"]) == 4
    metrics = client.get("/api/ai/metrics").json()
    assert metrics["summary"]["requests"] == 4
    assert metrics["summary"]["average_latency_ms"] == 12
    assert client.get("/api/ai/benchmarks").json()["items"][0]["model_id"] == "test-model"


def test_opencode_endpoint_is_loopback_only_and_write_permissions_cannot_be_approved(monkeypatch):
    monkeypatch.setenv("OPENCODE_URL", "http://203.0.113.8:4096")
    response = TestClient(app).get("/api/opencode/health")
    assert response.status_code == 400

    import app.opencode_service as service

    async def fake_permissions(session_id, project_id):
        return [{"id": "perm_edit", "permission": "edit"}]

    async def unexpected_request(*args, **kwargs):
        pytest.fail("A blocked write permission must not be forwarded to OpenCode.")

    monkeypatch.setattr(service, "get_pending_permissions", fake_permissions)
    monkeypatch.setattr(service, "_request", unexpected_request)
    with pytest.raises(PermissionError, match="blocked"):
        import asyncio

        asyncio.run(service.respond_to_permission("ses_123", "project_" + "a" * 32, "perm_edit", "once"))
