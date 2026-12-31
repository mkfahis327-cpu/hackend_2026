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

    # Delete scan cascades to findings
    del_resp = isolated_client.delete(f"/api/scans/{scan_id}")
    assert del_resp.status_code == 200
    assert isolated_client.get(f"/api/scans/{scan_id}").status_code == 404
