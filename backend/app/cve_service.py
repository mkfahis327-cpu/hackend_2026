"""CVE & CWE Intelligence Service.

Provides:
1. Deterministic CWE + OWASP Top 10 + reference CVE context mapped to scanner rules
   (explicitly marked as educational/reference context, never fabricated as live detections).
2. Live NVD CVE API v2 search via HTTPX (/api/cve/search).
3. Live OSV.dev open-source package vulnerability checks via HTTPX (/api/cve/osv).
"""
from __future__ import annotations

import re
from typing import Any, Optional

import httpx


# Deterministic mapping of scanner rules -> CWE, OWASP, and reference study CVEs
RULE_CWE_INTEL: dict[str, dict[str, Any]] = {
    "WEB-HDR-01": {
        "cwe": "CWE-693",
        "cwe_name": "Protection Mechanism Failure (Missing CSP / XSS Defense)",
        "owasp": "A05:2021 Security Misconfiguration",
        "search_keyword": "Content-Security-Policy XSS",
        "reference_note": "Missing CSP weakens defense-in-depth if any reflected or DOM XSS sink exists.",
    },
    "WEB-CSP-01": {
        "cwe": "CWE-79",
        "cwe_name": "Improper Neutralization of Input During Web Page Generation (XSS)",
        "owasp": "A03:2021 Injection",
        "search_keyword": "Cross-Site Scripting CSP",
        "reference_note": "CSP without script restrictions leaves script injection unmitigated.",
    },
    "WEB-HDR-02": {
        "cwe": "CWE-319",
        "cwe_name": "Cleartext Transmission of Sensitive Information",
        "owasp": "A02:2021 Cryptographic Failures",
        "search_keyword": "HSTS SSL stripping downgrade",
        "reference_note": "Absence of HSTS permits initial plain-HTTP downgrade interception.",
    },
    "WEB-HDR-04": {
        "cwe": "CWE-1021",
        "cwe_name": "Improper Restriction of Rendered UI Layers (Clickjacking)",
        "owasp": "A04:2021 Insecure Design",
        "search_keyword": "clickjacking X-Frame-Options",
        "reference_note": "Pages lacking frame-ancestors or X-Frame-Options may be framed by untrusted origins.",
    },
    "WEB-COOKIE-01": {
        "cwe": "CWE-614",
        "cwe_name": "Sensitive Cookie in HTTPS Session Without Secure/HttpOnly Attribute",
        "owasp": "A07:2021 Identification and Authentication Failures",
        "search_keyword": "session cookie HttpOnly Secure",
        "reference_note": "Cookies without Secure/HttpOnly/SameSite face interception, XSS theft, or CSRF risk.",
    },
    "WEB-TLS-01": {
        "cwe": "CWE-319",
        "cwe_name": "Cleartext Transmission over HTTP",
        "owasp": "A02:2021 Cryptographic Failures",
        "search_keyword": "cleartext HTTP credential exposure",
        "reference_note": "Unencrypted HTTP allows passive traffic capture and active response modification.",
    },
    "WEB-TLS-02": {
        "cwe": "CWE-326",
        "cwe_name": "Inadequate Encryption Strength (Deprecated TLS)",
        "owasp": "A02:2021 Cryptographic Failures",
        "search_keyword": "TLS 1.0 TLS 1.1 downgrade",
        "reference_note": "Deprecated TLS 1.0/1.1 protocols have known cryptographic weaknesses (e.g., POODLE/BEAST classes).",
    },
    "WEB-PRIV-01": {
        "cwe": "CWE-311",
        "cwe_name": "Missing Encryption of Sensitive Data (Active Mixed Content)",
        "owasp": "A02:2021 Cryptographic Failures",
        "search_keyword": "mixed content script injection",
        "reference_note": "HTTP scripts loaded on HTTPS pages can be replaced in transit.",
    },
    "WEB-PRIV-03": {
        "cwe": "CWE-829",
        "cwe_name": "Inclusion of Functionality from Untrusted Control Sphere (Missing SRI)",
        "owasp": "A08:2021 Software and Data Integrity Failures",
        "search_keyword": "Subresource Integrity CDN supply chain",
        "reference_note": "Third-party scripts without integrity hashes execute whatever the external CDN serves.",
    },
    "WEB-MAIL-01": {
        "cwe": "CWE-290",
        "cwe_name": "Authentication Bypass by Spoofing (Missing SPF/DMARC)",
        "owasp": "A05:2021 Security Misconfiguration",
        "search_keyword": "SPF DMARC email spoofing",
        "reference_note": "Domains without SPF/DMARC can be spoofed in phishing campaigns.",
    },
    "WEB-MAIL-03": {
        "cwe": "CWE-290",
        "cwe_name": "Authentication Bypass by Spoofing (Missing DMARC)",
        "owasp": "A05:2021 Security Misconfiguration",
        "search_keyword": "DMARC spoofing",
        "reference_note": "Receiving mail servers lack domain-owner rejection rules without DMARC.",
    },
    "VULN-SQL-01": {
        "cwe": "CWE-89",
        "cwe_name": "SQL Injection",
        "owasp": "A03:2021 Injection",
        "search_keyword": "SQL injection parameterized query",
        "reference_note": "Concatenating variables into SQL strings enables arbitrary query manipulation.",
    },
    "VULN-HTML-01": {
        "cwe": "CWE-79",
        "cwe_name": "Cross-Site Scripting (Raw HTML Sink)",
        "owasp": "A03:2021 Injection",
        "search_keyword": "DOM XSS innerHTML",
        "reference_note": "Unsanitized innerHTML / dangerouslySetInnerHTML sinks execute injected scripts.",
    },
    "VULN-CMD-01": {
        "cwe": "CWE-78",
        "cwe_name": "OS Command Injection",
        "owasp": "A03:2021 Injection",
        "search_keyword": "OS command injection",
        "reference_note": "Interpolating untrusted input into shell commands permits arbitrary command execution.",
    },
    "VULN-PATH-01": {
        "cwe": "CWE-22",
        "cwe_name": "Path Traversal",
        "owasp": "A01:2021 Broken Access Control",
        "search_keyword": "path traversal directory",
        "reference_note": "Unchecked path joins allow escaping intended base directories via '../'.",
    },
    "VULN-PICKLE-01": {
        "cwe": "CWE-502",
        "cwe_name": "Deserialization of Untrusted Data",
        "owasp": "A08:2021 Software and Data Integrity Failures",
        "search_keyword": "Python pickle deserialization RCE",
        "reference_note": "pickle.load/loads executes arbitrary Python objects on untrusted inputs.",
    },
    "VULN-SECRET-01": {
        "cwe": "CWE-798",
        "cwe_name": "Use of Hard-coded Credentials",
        "owasp": "A07:2021 Identification and Authentication Failures",
        "search_keyword": "hardcoded credentials secret",
        "reference_note": "Hardcoded secrets expose signing keys and API tokens to source readers.",
    },
    "VULN-HASH-01": {
        "cwe": "CWE-328",
        "cwe_name": "Use of Weak Hash (MD5/SHA-1)",
        "owasp": "A02:2021 Cryptographic Failures",
        "search_keyword": "MD5 weak password hash",
        "reference_note": "Unsalted fast hashes allow rapid offline brute-force cracking.",
    },
    "VULN-RAND-01": {
        "cwe": "CWE-338",
        "cwe_name": "Use of Cryptographically Weak PRNG",
        "owasp": "A02:2021 Cryptographic Failures",
        "search_keyword": "weak random Math.random token",
        "reference_note": "Predictable PRNG outputs make password reset or session tokens guessable.",
    },
}


def correlate_findings_to_cwe(findings: list[dict[str, Any]], scan: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Build deterministic CWE/OWASP intelligence & searchable product/dependency queries from scan findings."""
    cwe_groups: dict[str, dict[str, Any]] = {}
    for f in findings:
        rid = str(f.get("rule_id") or "")
        intel = RULE_CWE_INTEL.get(rid)
        if not intel:
            continue
        cwe = intel["cwe"]
        entry = cwe_groups.setdefault(
            cwe,
            {
                "cwe": cwe,
                "name": intel["cwe_name"],
                "owasp": intel["owasp"],
                "search_keyword": intel["search_keyword"],
                "reference_note": intel["reference_note"],
                "matched_rules": [],
                "finding_count": 0,
                "highest_severity": f.get("severity", "Info"),
            },
        )
        if rid not in entry["matched_rules"]:
            entry["matched_rules"].append(rid)
        entry["finding_count"] += 1

    suggested_cve_queries: list[str] = []
    if scan:
        intel_block = scan.get("intelligence") or {}
        server = (intel_block.get("http_details") or {}).get("server")
        if isinstance(server, str) and server.strip():
            # e.g. "nginx/1.18.0" -> "nginx 1.18.0"
            cleaned = re.sub(r"[()/]", " ", server).strip()
            if cleaned:
                suggested_cve_queries.append(cleaned[:60])
        for tech in intel_block.get("tech_stack") or []:
            if tech not in suggested_cve_queries:
                suggested_cve_queries.append(str(tech))

    dependencies = (scan or {}).get("parsed_dependencies") or []
    return {
        "cwe_mappings": list(cwe_groups.values()),
        "suggested_cve_queries": suggested_cve_queries[:10],
        "dependencies": dependencies[:30],
    }


def _extract_cvss(metrics: dict[str, Any]) -> tuple[Optional[float], Optional[str]]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key)
        if isinstance(items, list) and items:
            data = (items[0] or {}).get("cvssData") or {}
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or (items[0] or {}).get("baseSeverity")
            if score is not None:
                return float(score), str(sev) if sev else None
    return None, None


async def search_nvd_cves(query: str, limit: int = 8) -> dict[str, Any]:
    """Query the official NIST NVD CVE 2.0 API via HTTPX."""
    cleaned = query.strip()
    cve_pattern = re.fullmatch(r"CVE-\d{4}-\d{4,7}", cleaned, re.I)
    params: dict[str, Any] = {"resultsPerPage": max(1, min(limit, 20))}
    if cve_pattern:
        params["cveId"] = cleaned.upper()
    else:
        params["keywordSearch"] = cleaned

    async with httpx.AsyncClient(timeout=12.0) as client:
        resp = await client.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params=params,
            headers={"User-Agent": "Hackend-Security-Dashboard/1.0", "Accept": "application/json"},
        )
        resp.raise_for_status()
        payload = resp.json()

    vulns = payload.get("vulnerabilities") or []
    items: list[dict[str, Any]] = []
    for entry in vulns:
        cve = (entry or {}).get("cve") or {}
        cid = cve.get("id")
        if not cid:
            continue
        descs = cve.get("descriptions") or []
        en_desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "") or (
            descs[0].get("value", "") if descs else ""
        )
        score, sev = _extract_cvss(cve.get("metrics") or {})
        cwes = []
        for w in cve.get("weaknesses") or []:
            for d in w.get("description") or []:
                val = str(d.get("value") or "")
                if val.startswith("CWE-"):
                    cwes.append(val)
        refs = [r.get("url") for r in (cve.get("references") or [])[:3] if r.get("url")]
        items.append(
            {
                "id": cid,
                "published": cve.get("published"),
                "last_modified": cve.get("lastModified"),
                "cvss_score": score,
                "severity": (sev or "UNKNOWN").title(),
                "cwes": sorted(set(cwes)),
                "description": str(en_desc)[:600],
                "references": refs,
                "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            }
        )

    return {
        "source": "NIST NVD API 2.0",
        "query": cleaned,
        "total_results": payload.get("totalResults", len(items)),
        "items": items,
    }


async def query_osv_dependencies(packages: list[dict[str, Any]]) -> dict[str, Any]:
    """Query Google's OSV.dev batch API via HTTPX for known package vulnerabilities."""
    queries = []
    meta = []
    for pkg in packages[:30]:
        name = str(pkg.get("name") or "").strip()
        if not name:
            continue
        q: dict[str, Any] = {
            "package": {
                "name": name,
                "ecosystem": pkg.get("ecosystem") or "PyPI",
            }
        }
        if pkg.get("version"):
            q["version"] = str(pkg["version"]).strip()
        queries.append(q)
        meta.append({"name": name, "version": pkg.get("version"), "ecosystem": q["package"]["ecosystem"]})

    if not queries:
        return {"source": "OSV.dev", "results": []}

    async with httpx.AsyncClient(timeout=12.0) as client:
        resp = await client.post(
            "https://api.osv.dev/v1/querybatch",
            json={"queries": queries},
            headers={"User-Agent": "Hackend-Security-Dashboard/1.0"},
        )
        resp.raise_for_status()
        payload = resp.json()

    batch_results = payload.get("results") or []
    output: list[dict[str, Any]] = []
    for pkg_meta, res in zip(meta, batch_results):
        vulns = (res or {}).get("vulns") or []
        output.append(
            {
                **pkg_meta,
                "vuln_count": len(vulns),
                "vulns": [
                    {
                        "id": v.get("id"),
                        "summary": v.get("summary") or "Known vulnerability advisory",
                        "modified": v.get("modified"),
                        "url": f"https://osv.dev/vulnerability/{v.get('id')}",
                    }
                    for v in vulns[:8]
                    if v.get("id")
                ],
            }
        )

    return {"source": "OSV.dev", "results": output}
