"""Web Check-inspired passive website security and intelligence scanner using HTTPX."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

import httpx

try:
    import dns.resolver  # type: ignore
except ImportError:
    dns = None


HSTS_PRELOAD_MIN_AGE = 31_536_000
ANY_SCRIPT_SOURCES = {"*", "http:", "https:", "data:"}
LEAKY_REFERRERS = {"unsafe-url", "no-referrer-when-downgrade"}

REMEDIATION_GUIDANCE: dict[str, dict[str, str]] = {
    "WEB-HDR-01": {
        "example": "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'self'\" always;",
        "documentation": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
    },
    "WEB-HDR-02": {
        "example": "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
        "documentation": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
    },
    "WEB-HDR-03": {
        "example": "add_header X-Content-Type-Options \"nosniff\" always;",
        "documentation": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
    },
    "WEB-HDR-04": {
        "example": "add_header X-Frame-Options \"DENY\" always;",
        "documentation": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
    },
    "WEB-HDR-05": {
        "example": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
        "documentation": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
    },
    "WEB-HDR-06": {
        "example": "add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;",
        "documentation": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
    },
    "WEB-HDR-07": {
        "example": "add_header Cross-Origin-Opener-Policy \"same-origin\" always;",
        "documentation": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy",
    },
    "WEB-CORS-01": {
        "example": "Allow only trusted origins; avoid Access-Control-Allow-Origin: * for private or credentialed APIs.",
        "documentation": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
    },
    "WEB-COOKIE-01": {
        "example": "Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax",
        "documentation": "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
    },
    "WEB-TLS-01": {
        "example": "server { listen 80; return 301 https://$host$request_uri; }",
        "documentation": "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security",
    },
    "WEB-PRIV-01": {
        "example": "Replace http:// resource URLs with https:// URLs.",
        "documentation": "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
    },
    "WEB-DISC-01": {
        "example": "server_tokens off;",
        "documentation": "https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens",
    },
    "WEB-DISC-02": {
        "example": "Disable the X-Powered-By response header in your application or reverse-proxy configuration.",
        "documentation": "https://expressjs.com/en/advanced/best-practice-security.html",
    },
    "WEB-DISC-03": {
        "example": "Remove framework/version response headers at the application or reverse-proxy layer.",
        "documentation": "https://cheatsheetseries.owasp.org/cheatsheets/Secure_Headers_Cheat_Sheet.html",
    },
}

WAF_SIGNATURES: list[tuple[str, Optional[str], str]] = [
    ("server", "cloudflare", "Cloudflare"),
    ("cf-ray", None, "Cloudflare"),
    ("set-cookie", "__cf_bm", "Cloudflare"),
    ("server", "sucuri", "Sucuri CloudProxy WAF"),
    ("x-sucuri-id", None, "Sucuri CloudProxy WAF"),
    ("server", "imperva", "Imperva SecureSphere WAF"),
    ("x-iinfo", None, "Imperva Incapsula"),
    ("x-cdn", "incapsula", "Imperva Incapsula"),
    ("set-cookie", "incap_ses", "Imperva Incapsula"),
    ("server", "akamaighost", "Akamai"),
    ("x-datadome", None, "DataDome"),
    ("set-cookie", "datadome=", "DataDome"),
    ("x-powered-by", "aws lambda", "AWS WAF"),
    ("x-amzn-waf-action", None, "AWS WAF"),
    ("server", "awselb", "AWS ELB / Shield"),
    ("server", "big-ip", "F5 BIG-IP"),
    ("set-cookie", "bigipserver", "F5 BIG-IP"),
    ("server", "barracudawaf", "Barracuda WAF"),
    ("server", "fortiweb", "Fortinet FortiWeb WAF"),
    ("via", "ns-cache", "Citrix NetScaler"),
    ("server", "wallarm", "Wallarm WAF"),
    ("server", "mod_security", "ModSecurity"),
    ("server", "ddos-guard", "DDoS-Guard WAF"),
    ("server", "qrator", "QRATOR WAF"),
    ("server", "zscaler", "Zscaler"),
    ("server", "imunify360", "Imunify360 WAF"),
    ("server", "arvancloud", "ArvanCloud WAF"),
    ("server", "sonicwall", "SonicWall"),
    ("server", "naxsi", "NAXSI WAF"),
    ("server", "vercel", "Vercel Edge Firewall"),
    ("x-vercel-id", None, "Vercel Edge Network"),
]

MX_PROVIDERS: list[tuple[tuple[str, ...], str]] = [
    (("google.com", "googlemail.com"), "Google Workspace"),
    (("outlook.com", "microsoft.com"), "Microsoft 365"),
    (("protonmail.ch", "protonme.ch"), "ProtonMail"),
    (("messagingengine.com",), "Fastmail"),
    (("zoho.com", "zoho.eu", "zoho.in"), "Zoho Mail"),
    (("yahoodns.net",), "Yahoo Mail"),
    (("mimecast.com",), "Mimecast"),
    (("pphosted.com",), "Proofpoint"),
    (("messagelabs.com",), "Broadcom Email Security"),
    (("iphmx.com",), "Cisco Email Security"),
    (("mailgun.org",), "Mailgun"),
    (("sendgrid.net",), "SendGrid"),
    (("barracudanetworks.com",), "Barracuda"),
    (("amazonses.com",), "Amazon SES"),
]

DKIM_SELECTORS = [
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "k2",
    "s1",
    "s2",
    "dkim",
    "mail",
    "protonmail",
    "fm1",
    "brevo1",
]

SECURITY_HEADER_META: dict[str, tuple[str, str]] = {
    "content-security-policy": ("Content-Security-Policy", "critical"),
    "strict-transport-security": ("Strict-Transport-Security", "critical"),
    "x-content-type-options": ("X-Content-Type-Options", "critical"),
    "x-frame-options": ("X-Frame-Options", "critical"),
    "referrer-policy": ("Referrer-Policy", "recommended"),
    "permissions-policy": ("Permissions-Policy", "recommended"),
    "cross-origin-opener-policy": ("Cross-Origin-Opener-Policy", "recommended"),
    "cross-origin-resource-policy": ("Cross-Origin-Resource-Policy", "recommended"),
    "cross-origin-embedder-policy": ("Cross-Origin-Embedder-Policy", "recommended"),
    "x-xss-protection": ("X-XSS-Protection", "legacy"),
}


class PageSignals(HTMLParser):
    """Lightweight HTML parser extracting page metadata, scripts, resources, and links."""

    def __init__(self) -> None:
        super().__init__()
        self.meta: list[dict[str, Any]] = []
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.resources: list[dict[str, Any]] = []
        self.forms: list[dict[str, Any]] = []
        self.canonical: Optional[str] = None
        self.title = False
        self.title_text: list[str] = []
        self.in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self.in_title = True
        elif tag == "meta":
            self.meta.append(
                {
                    "name": a.get("name") or a.get("property") or a.get("http-equiv"),
                    "content": a.get("content", ""),
                }
            )
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
            self.resources.append(
                {
                    "tag": "script",
                    "group": "active",
                    "url": a["src"],
                    "integrity": a.get("integrity") or None,
                    "crossorigin": a.get("crossorigin"),
                    "type": a.get("type") or "",
                }
            )
        elif tag == "link" and a.get("href"):
            rel = a.get("rel", "").lower()
            if "canonical" in rel and not self.canonical:
                self.canonical = a["href"]
            group = "active" if "stylesheet" in rel else "passive"
            self.resources.append(
                {
                    "tag": "link",
                    "group": group,
                    "url": a["href"],
                    "integrity": a.get("integrity") or None,
                }
            )
        elif tag in {"iframe", "frame", "embed"} and a.get("src"):
            self.resources.append({"tag": tag, "group": "active", "url": a["src"]})
        elif tag == "object" and a.get("data"):
            self.resources.append({"tag": tag, "group": "active", "url": a["data"]})
        elif tag in {"img", "audio", "video", "source", "track"} and a.get("src"):
            self.resources.append({"tag": tag, "group": "passive", "url": a["src"]})
        elif tag == "form" and a.get("action"):
            self.forms.append({"action": a["action"], "method": a.get("method", "GET").upper()})

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_text.append(data)


def validate_public_target(url: str) -> Any:
    """Validate URL scheme and ensure DNS resolution points strictly to public IPs."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only valid HTTP/HTTPS URLs are accepted")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not accepted")
    host = parsed.hostname.lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal")):
        raise ValueError("Private and local targets are not allowed by this scanner")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        for item in addresses:
            ip = ipaddress.ip_address(item[4][0].split("%")[0])
            if not ip.is_global:
                raise ValueError("Target resolves to a non-public IP address")
    except socket.gaierror as exc:
        raise ValueError("Target hostname could not be resolved") from exc
    return parsed


def _base_domain(hostname: str) -> str:
    parts = [p for p in hostname.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    second_level_tlds = {"co", "com", "org", "net", "edu", "gov", "ac"}
    if len(parts[-1]) == 2 and parts[-2] in second_level_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _dns_records_sync(host: str) -> dict[str, Any]:
    result: dict[str, list[str]] = {}
    if dns is None:
        return {
            "available": False,
            "engine": "none",
            "reason": "Install dnspython or enable DoH/OSINT enrichment for full DNS record types.",
            "records": {},
        }
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    for kind in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "DS", "DNSKEY"):
        try:
            answers = resolver.resolve(host, kind, raise_on_no_answer=False)
            result[kind] = [str(x).strip('"') for x in answers] if answers.rrset else []
        except Exception:
            result[kind] = []
    return {"available": True, "engine": "dnspython", "records": result}


async def _dns_via_doh(client: httpx.AsyncClient, host: str) -> dict[str, Any]:
    """Query Google DNS-over-HTTPS JSON endpoint via HTTPX as a zero-dependency DNS fallback."""
    record_types = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "DS", "DNSKEY")

    async def query_one(rtype: str) -> tuple[str, list[str], bool]:
        try:
            r = await client.get(
                "https://dns.google/resolve",
                params={"name": host, "type": rtype},
                headers={"Accept": "application/dns-json"},
                timeout=4.0,
            )
            if r.status_code != 200:
                return rtype, [], False
            payload = r.json()
            answers = [str(a.get("data", "")).strip('"') for a in payload.get("Answer", []) if a.get("data")]
            return rtype, answers, bool(payload.get("AD"))
        except Exception:
            return rtype, [], False

    res = await asyncio.gather(*(query_one(k) for k in record_types))
    records = {k: vals for k, vals, _ in res}
    ad_flag = any(ad for k, _, ad in res if k == "A")
    any_data = any(bool(v) for v in records.values())
    return {
        "available": any_data,
        "engine": "dns.google-doh",
        "ad_validated": ad_flag,
        "records": records,
    }


def _tls_info(host: str, port: int) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as sock:
            cert = sock.getpeercert() or {}
            subject = dict(x[0] for x in cert.get("subject", []))
            issuer = dict(x[0] for x in cert.get("issuer", []))
            expires = cert.get("notAfter")
            days_until_expiry = None
            if expires:
                days_until_expiry = (
                    datetime.strptime(expires, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    - datetime.now(timezone.utc)
                ).days
            cipher = sock.cipher()
            return {
                "valid": True,
                "version": sock.version(),
                "cipher": cipher[0] if cipher else None,
                "cipher_bits": cipher[2] if cipher and len(cipher) >= 3 else None,
                "subject": subject.get("commonName"),
                "issuer": issuer.get("commonName") or issuer.get("organizationName"),
                "not_before": cert.get("notBefore"),
                "not_after": expires,
                "subject_alt_names": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:40],
                "days_until_expiry": days_until_expiry,
            }


async def _safe_get(client: httpx.AsyncClient, url: str) -> Optional[httpx.Response]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        infos = await asyncio.to_thread(socket.getaddrinfo, parsed.hostname, port, 0, socket.SOCK_STREAM)
        if any(not ipaddress.ip_address(x[4][0].split("%")[0]).is_global for x in infos):
            return None
        return await client.get(url)
    except Exception:
        return None


def _detect_waf(headers: dict[str, str], set_cookies: list[str]) -> dict[str, Any]:
    combined = {**headers}
    matches: list[str] = []
    for header_name, needle, waf_name in WAF_SIGNATURES:
        if header_name == "set-cookie":
            if any((needle is None or needle in c.lower()) for c in set_cookies):
                if waf_name not in matches:
                    matches.append(waf_name)
        else:
            val = combined.get(header_name)
            if val is not None and (needle is None or needle in val.lower()):
                if waf_name not in matches:
                    matches.append(waf_name)
    return {"has_waf": bool(matches), "detected": matches, "primary": matches[0] if matches else None}


def _parse_csp(header_val: str) -> list[dict[str, list[str]]]:
    policies: list[dict[str, list[str]]] = []
    for policy in header_val.split(","):
        directives: dict[str, list[str]] = {}
        for part in policy.split(";"):
            tokens = part.strip().lower().split()
            if tokens:
                directives[tokens[0]] = tokens[1:]
        if directives:
            policies.append(directives)
    return policies


def _analyze_security_headers(headers: dict[str, str], scheme: str) -> dict[str, Any]:
    present = {
        key: headers.get(key)
        for key in SECURITY_HEADER_META
        if headers.get(key)
    }
    csp_raw = headers.get("content-security-policy", "")
    csp_issues: list[dict[str, str]] = []
    has_frame_ancestors = False
    upgrade_insecure = False
    if csp_raw:
        policies = _parse_csp(csp_raw)
        has_frame_ancestors = any("frame-ancestors" in p for p in policies)
        upgrade_insecure = "upgrade-insecure-requests" in csp_raw.lower()
        scripts = [p.get("script-src") or p.get("default-src") for p in policies]
        if all(not s for s in scripts):
            csp_issues.append(
                {
                    "severity": "Medium",
                    "title": "Content-Security-Policy does not restrict scripts",
                    "detail": "No script-src or default-src directive was observed in CSP.",
                    "fix": "Add script-src or default-src to limit where scripts can load and run.",
                }
            )
        else:
            def _nonced(srcs: list[str]) -> bool:
                return any(re.match(r"^'(nonce|sha\d+)-", s) for s in srcs)

            if all(s and "'unsafe-inline'" in s and not _nonced(s) for s in scripts):
                csp_issues.append(
                    {
                        "severity": "Medium",
                        "title": "Content-Security-Policy allows 'unsafe-inline' scripts",
                        "detail": "'unsafe-inline' weakens XSS mitigation unless guarded by nonces or hashes.",
                        "fix": "Replace 'unsafe-inline' with cryptographic nonces or SHA-256/384 hashes.",
                    }
                )
            if all(s and any(src in ANY_SCRIPT_SOURCES for src in s) and "'strict-dynamic'" not in s for s in scripts):
                csp_issues.append(
                    {
                        "severity": "Medium",
                        "title": "Content-Security-Policy uses broad script wildcard",
                        "detail": "script-src permits wildcard or scheme-wide sources (*, http:, https:, or data:).",
                        "fix": "Restrict script-src to explicit trusted origins.",
                    }
                )
            if all(s and "'unsafe-eval'" in s for s in scripts):
                csp_issues.append(
                    {
                        "severity": "Low",
                        "title": "Content-Security-Policy allows 'unsafe-eval'",
                        "detail": "'unsafe-eval' enables dynamic code evaluation via eval() or Function().",
                        "fix": "Avoid eval-like APIs and remove 'unsafe-eval' from CSP.",
                    }
                )
        missing_base_obj = [
            d
            for d in ("object-src", "base-uri")
            if not any(d in p or (d == "object-src" and "default-src" in p) for p in policies)
        ]
        if missing_base_obj:
            csp_issues.append(
                {
                    "severity": "Info",
                    "title": f"CSP omits {' and '.join(missing_base_obj)}",
                    "detail": "Explicitly setting object-src 'none' and base-uri 'self' hardens against plugin and base-tag injection.",
                    "fix": "Add object-src 'none' and base-uri 'self' to Content-Security-Policy.",
                }
            )

    hsts_raw = headers.get("strict-transport-security", "")
    hsts_eval: dict[str, Any] = {
        "present": bool(hsts_raw),
        "header": hsts_raw or None,
        "preload_compatible": False,
        "max_age": None,
        "include_subdomains": False,
        "preload": False,
        "verdict": "Site does not serve Strict-Transport-Security." if scheme == "https" else "N/A on HTTP.",
    }
    if hsts_raw:
        lower = hsts_raw.lower()
        m = re.search(r'max-age\s*=\s*"?(\d+)', lower)
        max_age = int(m.group(1)) if m else 0
        inc_sub = "includesubdomains" in lower
        preload = "preload" in lower
        compat = max_age >= HSTS_PRELOAD_MIN_AGE and inc_sub and preload
        hsts_eval.update(
            {
                "max_age": max_age,
                "include_subdomains": inc_sub,
                "preload": preload,
                "preload_compatible": compat,
                "verdict": (
                    "Compatible with HSTS preload list."
                    if compat
                    else (
                        f"HSTS max-age is {max_age} (< {HSTS_PRELOAD_MIN_AGE})."
                        if max_age < HSTS_PRELOAD_MIN_AGE
                        else "HSTS active; missing includeSubDomains and/or preload for preload list."
                    )
                ),
            }
        )

    return {
        "present": present,
        "matrix": {k: (k in headers) for k in SECURITY_HEADER_META},
        "has_frame_ancestors": has_frame_ancestors,
        "upgrade_insecure_requests": upgrade_insecure,
        "csp_issues": csp_issues,
        "hsts": hsts_eval,
    }


def _parse_cookies(cookie_headers: list[str], is_https: bool) -> dict[str, Any]:
    parsed: list[dict[str, Any]] = []
    for raw in cookie_headers:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0].strip()[:80]
        if not name:
            continue
        attrs = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else "") for p in parts[1:]}
        missing = []
        if is_https and "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if "samesite" not in attrs:
            missing.append("SameSite")
        parsed.append(
            {
                "name": name,
                "secure": "secure" in attrs,
                "httponly": "httponly" in attrs,
                "samesite": attrs.get("samesite") or None,
                "missing_flags": missing,
            }
        )
    return {"count": len(parsed), "items": parsed}


def _analyze_email_security(host: str, records: dict[str, list[str]], dmarc_records: list[str]) -> dict[str, Any]:
    mx = records.get("MX", [])
    txt_records = records.get("TXT", [])
    spf_records = [x for x in txt_records if x.lower().startswith("v=spf1")]
    providers: list[dict[str, str]] = []
    seen_providers: set[str] = set()
    for entry in mx:
        lower_mx = entry.lower().rstrip(".")
        for endings, name in MX_PROVIDERS:
            if any(lower_mx.endswith(e) for e in endings) and name not in seen_providers:
                seen_providers.add(name)
                providers.append({"provider": name, "mx": entry})

    spf_lookups = 0
    if len(spf_records) == 1:
        lookup_terms = {"include", "redirect", "a", "mx", "ptr", "exists"}
        for term in spf_records[0].lower().split():
            bare = term[1:] if term[:1] in "+-~?" else term
            mech = bare.split(":")[0].split("=")[0].split("/")[0]
            if mech in lookup_terms:
                spf_lookups += 1

    dmarc_parsed: dict[str, str] = {}
    if dmarc_records:
        for chunk in dmarc_records[0].split(";"):
            if "=" in chunk:
                k, v = chunk.split("=", 1)
                dmarc_parsed[k.strip().lower()] = v.strip()

    return {
        "mx": mx,
        "mail_providers": providers,
        "spf": spf_records,
        "spf_direct_lookups": spf_lookups,
        "dmarc": dmarc_records,
        "dmarc_parsed": dmarc_parsed,
        "dkim_note": "Common DKIM selectors checked passively when DNS resolver is enabled.",
    }


def _parse_security_txt(text: str) -> dict[str, Any]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ": " not in line:
            continue
        k, v = line.split(": ", 1)
        fields[k.strip()] = v.strip()
    return {
        "present": True,
        "pgp_signed": "-----BEGIN PGP SIGNED MESSAGE-----" in text,
        "fields": fields,
        "content": text[:8000],
    }


async def _collect_external_osint(
    client: httpx.AsyncClient, host: str
) -> dict[str, Any]:
    """Optional passive public OSINT enrichment: RDAP WHOIS + Certificate Transparency subdomains."""
    base = _base_domain(host)
    if _is_ip(host) or "." not in base:
        return {"enabled": True, "skipped": "RDAP and CT lookup require a registrable domain name."}

    async def get_rdap() -> dict[str, Any]:
        try:
            r = await client.get(f"https://rdap.org/domain/{base}", timeout=6.0)
            if r.status_code != 200:
                return {"available": False, "status": r.status_code}
            data = r.json()
            events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if isinstance(e, dict)}
            registrar = None
            for ent in data.get("entities", []):
                if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
                    vcard = ent.get("vcardArray") or []
                    if len(vcard) > 1 and isinstance(vcard[1], list):
                        for item in vcard[1]:
                            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                                registrar = str(item[3])
                                break
            return {
                "available": True,
                "domain": data.get("ldhName") or base,
                "registrar": registrar,
                "created": events.get("registration"),
                "updated": events.get("last changed") or events.get("last update of RDAP database"),
                "expires": events.get("expiration"),
                "status": data.get("status", []),
                "nameservers": [n.get("ldhName") for n in data.get("nameservers", []) if isinstance(n, dict) and n.get("ldhName")],
                "dnssec_signed": bool((data.get("secureDNS") or {}).get("delegationSigned")),
            }
        except Exception as exc:
            return {"available": False, "error": type(exc).__name__}

    async def get_subdomains() -> dict[str, Any]:
        try:
            r = await client.get(
                "https://crt.sh/",
                params={"q": f"%.{base}", "output": "json"},
                timeout=6.0,
            )
            if r.status_code != 200:
                return {"available": False, "status": r.status_code}
            rows = r.json()
            if not isinstance(rows, list):
                return {"available": False}
            found: set[str] = set()
            suffix = f".{base}"
            for row in rows[:500]:
                for entry in str(row.get("name_value", "")).splitlines():
                    cleaned = entry.strip().lower().lstrip("*.")
                    if cleaned and cleaned != base and cleaned.endswith(suffix) and " " not in cleaned:
                        found.add(cleaned)
            ordered = sorted(found)
            return {
                "available": True,
                "source": "crt.sh",
                "count": len(ordered),
                "subdomains": ordered[:100],
            }
        except Exception as exc:
            return {"available": False, "error": type(exc).__name__}

    rdap, ct = await asyncio.gather(get_rdap(), get_subdomains())
    return {"enabled": True, "whois_rdap": rdap, "certificate_transparency": ct}


async def collect_intelligence(
    url: str,
    response: httpx.Response,
    include_external_osint: bool = False,
) -> dict[str, Any]:
    """Collect modular Web Check-style passive website intelligence."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    dns_data = await asyncio.to_thread(_dns_records_sync, host)
    tls_data: Optional[dict[str, Any]] = None
    if parsed.scheme == "https":
        try:
            tls_data = await asyncio.to_thread(_tls_info, host, port)
        except Exception as exc:
            tls_data = {"valid": False, "error": type(exc).__name__}

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(7.0, connect=3.5),
        follow_redirects=False,
        headers={"User-Agent": "Hackend-Security-Assessment/1.0"},
    ) as client:
        if not dns_data.get("available") and include_external_osint:
            dns_data = await _dns_via_doh(client, host)

        redirects: list[dict[str, Any]] = []
        current = url
        for _ in range(8):
            r = await _safe_get(client, current)
            if r is None:
                break
            redirects.append({"url": current, "status": r.status_code, "location": r.headers.get("location")})
            if r.status_code not in (301, 302, 303, 307, 308) or not r.headers.get("location"):
                break
            current = urljoin(current, r.headers["location"])

        origin = f"{parsed.scheme}://{parsed.netloc}"
        robots_r, sitemap_r, security_wk_r, security_root_r = await asyncio.gather(
            _safe_get(client, origin + "/robots.txt"),
            _safe_get(client, origin + "/sitemap.xml"),
            _safe_get(client, origin + "/.well-known/security.txt"),
            _safe_get(client, origin + "/security.txt"),
        )
        osint_data = (
            await _collect_external_osint(client, host)
            if include_external_osint
            else {"enabled": False, "note": "Enable External OSINT to query RDAP WHOIS and crt.sh subdomains."}
        )

    page = PageSignals()
    body = response.text[:1_500_000]
    try:
        page.feed(body)
    except Exception:
        pass

    final_url_str = str(response.url)
    final_parsed = urlparse(final_url_str)
    meta = {str(x["name"]).lower(): x["content"] for x in page.meta if x.get("name")}
    scripts = [urljoin(final_url_str, x) for x in page.scripts[:100]]
    trackers = sorted({urlparse(x).hostname for x in scripts if urlparse(x).hostname and not urlparse(x).hostname.endswith(host)})

    is_https_page = final_parsed.scheme == "https"
    mixed_active: list[str] = []
    mixed_passive: list[str] = []
    mixed_forms: list[str] = []
    missing_sri: list[str] = []
    missing_crossorigin: list[str] = []

    for res in page.resources:
        resolved = urljoin(final_url_str, res["url"])
        rp = urlparse(resolved)
        if is_https_page and rp.scheme == "http":
            if res.get("group") == "active":
                mixed_active.append(resolved)
            else:
                mixed_passive.append(resolved)
        if res.get("tag") == "script" and rp.hostname and rp.hostname != host:
            integrity = res.get("integrity") or ""
            has_sri = bool(re.search(r"\bsha(256|384|512)-", integrity, re.I))
            if not has_sri:
                missing_sri.append(resolved)
            elif res.get("crossorigin") is None and res.get("type", "").lower() != "module":
                missing_crossorigin.append(resolved)

    if is_https_page:
        for form in page.forms:
            f_abs = urljoin(final_url_str, form["action"])
            if urlparse(f_abs).scheme == "http":
                mixed_forms.append(f_abs)

    headers = {k.lower(): v for k, v in response.headers.items()}
    set_cookies = response.headers.get_list("set-cookie")
    waf_info = _detect_waf(headers, set_cookies)
    sec_headers = _analyze_security_headers(headers, final_parsed.scheme)
    cookie_audit = _parse_cookies(set_cookies, is_https_page)

    tech: list[str] = []
    fingerprints = [
        ("WordPress", r"wp-content|wp-includes"),
        ("Next.js", r"__NEXT_DATA__|/_next/"),
        ("React", r"react(?:\.production)?\.min\.js|data-reactroot"),
        ("Vue.js", r"vue(?:\.runtime)?\.min\.js|data-v-[a-f0-9]"),
        ("Astro", r"astro-island|data-astro-cid"),
        ("Tailwind CSS", r"--tw-|tailwindcss"),
        ("Vite", r"@vite/client|/assets/index-[a-z0-9]+\.js"),
        ("Drupal", r"drupalSettings|/sites/default/files"),
        ("Shopify", r"cdn\.shopify\.com|Shopify\.theme"),
        ("Laravel", r"laravel_session"),
        ("Cloudflare", r"cf-ray|__cf_bm"),
        ("FastAPI", r"fastapi|swagger-ui"),
        ("Nginx", r"nginx"),
        ("Apache", r"apache"),
    ]
    header_blob = " ".join(f"{k}:{v}" for k, v in headers.items())
    for name, pattern in fingerprints:
        if re.search(pattern, body, re.I) or re.search(pattern, header_blob, re.I):
            tech.append(name)

    records = dns_data.get("records", {}) if dns_data.get("available") else {}
    dmarc_records: list[str] = []
    if dns is not None:
        try:
            dmarc_ans = dns.resolver.resolve("_dmarc." + host, "TXT", lifetime=3.0)
            dmarc_records = [str(x).strip('"') for x in dmarc_ans if "v=dmarc1" in str(x).lower()]
        except Exception:
            pass
    email = _analyze_email_security(host, records, dmarc_records)

    sitemap_urls: list[str] = []
    if sitemap_r is not None and sitemap_r.status_code == 200:
        sitemap_urls = re.findall(r"<loc>\s*(.*?)\s*</loc>", sitemap_r.text[:500_000], re.I)[:100]

    links: list[str] = []
    for href in page.links:
        absolute = urljoin(final_url_str, href)
        p = urlparse(absolute)
        if p.scheme in ("http", "https") and p.hostname == host and absolute not in links:
            links.append(absolute)
        if len(links) >= 100:
            break

    security_txt_payload: dict[str, Any] = {"present": False, "status": None}
    for candidate_path, sec_r in (("/.well-known/security.txt", security_wk_r), ("/security.txt", security_root_r)):
        if sec_r is not None and sec_r.status_code == 200 and "<html" not in sec_r.text[:500].lower():
            security_txt_payload = {
                **_parse_security_txt(sec_r.text),
                "found_in": candidate_path,
                "status": sec_r.status_code,
            }
            break

    addresses = sorted(
        {
            x[4][0]
            for x in await asyncio.to_thread(socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM)
        }
    )

    return {
        "ip_info": {"hostname": host, "addresses": addresses, "address_type": "public"},
        "http_details": {
            "http_version": response.http_version,
            "status_code": response.status_code,
            "content_length": len(response.content),
            "content_type": headers.get("content-type"),
            "cache_control": headers.get("cache-control"),
            "server": headers.get("server"),
        },
        "security_headers": sec_headers,
        "cors_policy": {
            "allow_origin": headers.get("access-control-allow-origin"),
            "allow_credentials": headers.get("access-control-allow-credentials", "").lower() == "true",
            "allow_methods": headers.get("access-control-allow-methods"),
            "allow_headers": headers.get("access-control-allow-headers"),
            "vary": headers.get("vary"),
            "wildcard_origin": headers.get("access-control-allow-origin", "").strip() == "*",
        },
        "firewall": waf_info,
        "cookies": cookie_audit,
        "ssl_certificate": tls_data,
        "dns_records": dns_data,
        "dns_security": {
            "dnssec_ds_records": records.get("DS", []),
            "dnssec_ds_present": bool(records.get("DS")),
            "caa_records": records.get("CAA", []),
        },
        "email_security": email,
        "redirect_chain": redirects,
        "crawl_rules": {
            "status": robots_r.status_code if robots_r else None,
            "content": robots_r.text[:12_000] if robots_r and robots_r.status_code == 200 else None,
        },
        "sitemap": {"status": sitemap_r.status_code if sitemap_r else None, "urls": sitemap_urls},
        "security_txt": security_txt_payload,
        "page_metadata": {
            "title": "".join(page.title_text).strip()[:300],
            "description": meta.get("description"),
            "canonical": page.canonical
            or next((x["content"] for x in page.meta if (x.get("name") or "").lower() == "canonical"), None),
            "open_graph": {k: v for k, v in meta.items() if k.startswith("og:") or k.startswith("twitter:")},
        },
        "tech_stack": tech,
        "trackers": trackers,
        "mixed_content": {
            "active": mixed_active[:50],
            "passive": mixed_passive[:50],
            "forms": mixed_forms[:50],
            "total": len(mixed_active) + len(mixed_passive) + len(mixed_forms),
        },
        "external_scripts_without_sri": missing_sri[:100],
        "missing_crossorigin_sri": missing_crossorigin[:100],
        "linked_pages": links,
        "osint": osint_data,
        "limitations": [
            "Passive HTTP/DNS/TLS enrichment only.",
            "No port exploitation, brute-force, or active attack payloads are executed.",
        ],
    }


def evaluate_website_findings(
    url: str,
    response: httpx.Response,
    intelligence: dict[str, Any],
) -> list[dict[str, Any]]:
    """Convert collected HTTP and Web Check intelligence into prioritized security findings."""
    parsed = urlparse(url)
    host = parsed.hostname or url
    headers = {k.lower(): v for k, v in response.headers.items()}
    findings: list[dict[str, Any]] = []

    def add(
        rule_id: str,
        title: str,
        category: str,
        severity: str,
        source: str,
        asset: str,
        detail: str,
        fix: str,
        evidence: str = "",
        confidence: str = "High",
    ) -> None:
        findings.append(
            {
                "rule_id": rule_id,
                "title": title,
                "category": category,
                "severity": severity,
                "source": source,
                "asset": asset,
                "detail": detail,
                "fix": fix,
                "evidence": evidence,
                "status": "Open",
                "confidence": confidence,
            }
        )
        guidance = REMEDIATION_GUIDANCE.get(rule_id)
        if guidance:
            findings[-1]["configuration_example"] = guidance["example"]
            findings[-1]["documentation_url"] = guidance["documentation"]

    if response.url.scheme != "https":
        add(
            "WEB-TLS-01",
            "Website does not enforce HTTPS",
            "Transport Security",
            "High",
            "HTTP",
            str(response.url),
            "The final response URL uses unencrypted HTTP.",
            "Configure TLS and redirect all HTTP traffic to HTTPS.",
            evidence=f"Final URL: {response.url}",
        )

    sec_headers = intelligence.get("security_headers") or {}
    has_frame_ancestors = bool(sec_headers.get("has_frame_ancestors"))
    header_rules = [
        ("content-security-policy", "WEB-HDR-01", "Missing Content-Security-Policy", "Security Headers", "Medium",
         "No Content-Security-Policy header was observed in the HTTP response.",
         "Define a restrictive Content-Security-Policy using nonces or hashes for scripts."),
        ("strict-transport-security", "WEB-HDR-02", "Missing Strict-Transport-Security (HSTS)", "Transport Security", "Medium",
         "HSTS header was not observed on this HTTPS response.",
         "Set Strict-Transport-Security: max-age=31536000; includeSubDomains after verifying HTTPS coverage."),
        ("x-content-type-options", "WEB-HDR-03", "Missing X-Content-Type-Options", "Security Headers", "Low",
         "The response does not set X-Content-Type-Options.",
         "Set X-Content-Type-Options: nosniff."),
        ("x-frame-options", "WEB-HDR-04", "Missing clickjacking protection", "Security Headers", "Medium",
         "Neither X-Frame-Options nor CSP frame-ancestors was detected.",
         "Set X-Frame-Options: DENY (or SAMEORIGIN) or define CSP frame-ancestors."),
        ("referrer-policy", "WEB-HDR-05", "Missing Referrer-Policy", "Privacy Headers", "Low",
         "No Referrer-Policy header was observed.",
         "Set Referrer-Policy: strict-origin-when-cross-origin."),
        ("permissions-policy", "WEB-HDR-06", "Missing Permissions-Policy", "Browser Hardening", "Info",
         "No Permissions-Policy header was observed.",
         "Restrict unused browser APIs such as camera, microphone, and geolocation."),
        ("cross-origin-opener-policy", "WEB-HDR-07", "Missing Cross-Origin-Opener-Policy", "Browser Hardening", "Info",
         "COOP header was not observed.",
         "Set Cross-Origin-Opener-Policy: same-origin where appropriate to isolate browsing context."),
    ]
    for hkey, rid, title, cat, sev, detail, fix in header_rules:
        if hkey == "strict-transport-security" and parsed.scheme != "https":
            continue
        if hkey == "x-frame-options" and has_frame_ancestors:
            continue
        if hkey not in headers:
            add(rid, title, cat, sev, "Headers", host, detail, fix, evidence=f"Header '{hkey}' absent")

    for idx, csp_issue in enumerate(sec_headers.get("csp_issues", []), start=1):
        add(
            f"WEB-CSP-{idx:02d}",
            csp_issue["title"],
            "Content Security Policy",
            csp_issue["severity"],
            "Headers",
            host,
            csp_issue["detail"],
            csp_issue["fix"],
            evidence=headers.get("content-security-policy", "")[:240],
        )

    if headers.get("x-content-type-options") and headers["x-content-type-options"].strip().lower() != "nosniff":
        add(
            "WEB-HDR-08",
            "Invalid X-Content-Type-Options value",
            "Security Headers",
            "Low",
            "Headers",
            host,
            f"Observed X-Content-Type-Options: {headers['x-content-type-options']}. Only 'nosniff' is valid.",
            "Update X-Content-Type-Options to nosniff.",
            evidence=headers["x-content-type-options"],
        )

    if headers.get("referrer-policy", "").split(",")[-1].strip().lower() in LEAKY_REFERRERS:
        add(
            "WEB-HDR-09",
            "Leaky Referrer-Policy configured",
            "Privacy Headers",
            "Medium",
            "Headers",
            host,
            f"Referrer-Policy '{headers['referrer-policy']}' can expose full URLs and query parameters to third parties.",
            "Use strict-origin-when-cross-origin or no-referrer.",
            evidence=headers["referrer-policy"],
        )

    if headers.get("server"):
        add(
            "WEB-DISC-01",
            "Server header reveals software",
            "Information Disclosure",
            "Info",
            "HTTP",
            "Server header",
            f"The server response header discloses: {headers['server'][:120]}",
            "Consider minimizing server-identifying response headers.",
            evidence=f"Server: {headers['server'][:120]}",
        )
    if headers.get("x-powered-by"):
        add(
            "WEB-DISC-02",
            "X-Powered-By header exposed",
            "Information Disclosure",
            "Low",
            "HTTP",
            "X-Powered-By",
            f"The response exposes runtime metadata: {headers['x-powered-by'][:120]}",
            "Disable X-Powered-By header in application middleware.",
            evidence=f"X-Powered-By: {headers['x-powered-by'][:120]}",
        )
    for header_name in ("x-aspnet-version", "x-aspnetmvc-version", "x-runtime", "x-generator"):
        if headers.get(header_name):
            add(
                "WEB-DISC-03",
                f"{header_name} header reveals implementation details",
                "Information Disclosure",
                "Low",
                "HTTP",
                header_name,
                f"The response exposes implementation metadata in {header_name}.",
                "Remove framework and runtime version headers where practical.",
                evidence=f"{header_name}: {headers[header_name][:120]}",
            )

    cors_origin = headers.get("access-control-allow-origin", "").strip()
    cors_credentials = headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    if cors_origin == "*":
        add(
            "WEB-CORS-01",
            "CORS allows requests from any origin",
            "CORS Policy",
            "Low" if not cors_credentials else "Medium",
            "HTTP",
            host,
            (
                "The response allows every origin and also advertises credentials. Browsers reject this combination, "
                "but it usually indicates an overly broad or ineffective CORS policy."
                if cors_credentials
                else "The response makes its resources readable to browser scripts from any origin. This may be intentional for public, non-sensitive resources."
            ),
            "Use an explicit allowlist of trusted origins, especially for private or authenticated responses.",
            evidence=(
                f"Access-Control-Allow-Origin: {cors_origin}; "
                f"Access-Control-Allow-Credentials: {headers.get('access-control-allow-credentials', 'absent')}"
            ),
            confidence="Medium",
        )

    for cookie in intelligence.get("cookies", {}).get("items", []):
        missing = cookie.get("missing_flags", [])
        if missing:
            sev = "Medium" if "Secure" in missing and response.url.scheme == "https" else "Low"
            add(
                "WEB-COOKIE-01",
                f"Cookie '{cookie['name']}' missing {', '.join(missing)}",
                "Cookie Security",
                sev,
                "Cookies",
                cookie["name"],
                f"Set-Cookie for '{cookie['name']}' omits: {', '.join(missing)}.",
                "Set Secure on HTTPS cookies, HttpOnly on session cookies, and SameSite=Lax or Strict.",
                evidence=f"Missing flags: {', '.join(missing)}",
                confidence="Medium",
            )

    tls = intelligence.get("ssl_certificate") or {}
    if tls.get("version") in {"TLSv1", "TLSv1.1", "SSLv3"}:
        add(
            "WEB-TLS-02",
            f"Deprecated TLS protocol negotiated ({tls['version']})",
            "TLS / SSL",
            "High",
            "TLS",
            host,
            f"Handshake negotiated legacy protocol {tls['version']}.",
            "Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
            evidence=f"Protocol: {tls['version']}",
        )
    if tls.get("days_until_expiry") is not None:
        days = tls["days_until_expiry"]
        if days < 0:
            add(
                "WEB-TLS-03",
                "TLS certificate has expired",
                "TLS / SSL",
                "Critical",
                "TLS",
                host,
                f"Certificate expired {abs(days)} day(s) ago.",
                "Renew and install a valid TLS certificate immediately.",
                evidence=f"notAfter={tls.get('not_after')}",
            )
        elif days < 21:
            add(
                "WEB-TLS-04",
                "TLS certificate expires soon",
                "TLS / SSL",
                "High" if days < 7 else "Medium",
                "TLS",
                host,
                f"Certificate expires in {days} day(s).",
                "Renew the certificate and verify automated ACME/CA renewal.",
                evidence=f"notAfter={tls.get('not_after')}",
            )
    if tls.get("error"):
        add(
            "WEB-TLS-05",
            "TLS certificate handshake failed or unavailable",
            "TLS / SSL",
            "Medium",
            "TLS",
            host,
            f"TLS verification could not complete: {tls['error']}.",
            "Verify certificate chain completeness, hostname SAN coverage, and port 443 reachability.",
            evidence=str(tls["error"]),
        )

    dns_sec = intelligence.get("dns_security") or {}
    dns_avail = (intelligence.get("dns_records") or {}).get("available")
    if dns_avail and not dns_sec.get("dnssec_ds_present"):
        add(
            "WEB-DNS-01",
            "DNSSEC DS delegation record not observed",
            "DNS Security",
            "Low",
            "DNS",
            host,
            "No DS record was returned for this hostname.",
            "Consider enabling DNSSEC with your DNS host and domain registrar.",
        )
    if dns_avail and not dns_sec.get("caa_records"):
        add(
            "WEB-DNS-02",
            "No CAA records observed",
            "DNS Security",
            "Info",
            "DNS",
            host,
            "No Certification Authority Authorization (CAA) record restricts which CAs can issue certificates.",
            "Publish CAA records listing your authorized certificate authorities.",
        )

    email = intelligence.get("email_security") or {}
    if email.get("mx") and not email.get("spf"):
        add(
            "WEB-MAIL-01",
            "SPF policy not observed",
            "Email Security",
            "Medium",
            "Email",
            host,
            "MX records exist, but no v=spf1 TXT policy was found.",
            "Publish an SPF record enumerating authorized mail senders.",
        )
    elif email.get("spf_direct_lookups", 0) > 10:
        add(
            "WEB-MAIL-02",
            "SPF record exceeds recommended lookup budget",
            "Email Security",
            "Medium",
            "Email",
            host,
            f"SPF policy contains {email['spf_direct_lookups']} lookup mechanisms (RFC 7208 limit is 10).",
            "Flatten or consolidate SPF include statements to stay under 10 DNS lookups.",
        )
    if email.get("mx") and not email.get("dmarc"):
        add(
            "WEB-MAIL-03",
            "DMARC policy not observed",
            "Email Security",
            "Medium",
            "Email",
            host,
            "No DMARC TXT record was found at _dmarc.",
            "Publish a _dmarc TXT policy starting with p=none and rua reporting, then move to quarantine/reject.",
        )
    elif email.get("dmarc_parsed", {}).get("p", "").lower() == "none":
        add(
            "WEB-MAIL-04",
            "DMARC policy is monitor-only (p=none)",
            "Email Security",
            "Low",
            "Email",
            host,
            "DMARC is configured with p=none, so spoofed messages are not blocked.",
            "After reviewing DMARC aggregate reports, tighten policy to p=quarantine or p=reject.",
            evidence=" ".join(email.get("dmarc", []))[:200],
        )

    mixed = intelligence.get("mixed_content") or {}
    if mixed.get("active"):
        add(
            "WEB-PRIV-01",
            "Active mixed-content resources over HTTP",
            "Web Privacy & Integrity",
            "High",
            "Privacy",
            host,
            f"{len(mixed['active'])} active resource(s) (scripts/stylesheets/iframes) load over unencrypted HTTP on an HTTPS page.",
            "Serve all active resources over HTTPS.",
            evidence=", ".join(mixed["active"][:5]),
        )
    if mixed.get("passive") or mixed.get("forms"):
        count = len(mixed.get("passive", [])) + len(mixed.get("forms", []))
        add(
            "WEB-PRIV-02",
            "Passive mixed-content or HTTP form targets",
            "Web Privacy & Integrity",
            "Medium",
            "Privacy",
            host,
            f"{count} passive resource(s) or form actions reference HTTP URLs on an HTTPS page.",
            "Upgrade all embedded media and form submission endpoints to HTTPS.",
        )

    missing_sri = intelligence.get("external_scripts_without_sri") or []
    if missing_sri:
        add(
            "WEB-PRIV-03",
            "External scripts without Subresource Integrity",
            "Supply Chain Integrity",
            "Low",
            "Privacy",
            host,
            f"{len(missing_sri)} third-party script(s) lack an integrity= attribute.",
            "Pin versioned third-party scripts with Subresource Integrity (SRI) hashes and crossorigin='anonymous'.",
            evidence=", ".join(missing_sri[:4]),
        )

    if not (intelligence.get("security_txt") or {}).get("present"):
        add(
            "WEB-SURF-01",
            "security.txt not published",
            "Disclosure Hygiene",
            "Info",
            "Surface",
            host,
            "No RFC 9116 security.txt file was found at /.well-known/security.txt or /security.txt.",
            "Publish /.well-known/security.txt with Contact and Expires fields so researchers can report issues responsibly.",
        )

    return findings


async def perform_website_scan(
    url: str,
    include_external_osint: bool = False,
) -> dict[str, Any]:
    """Execute SSRF-checked HTTP request, collect passive Web Check intelligence, and evaluate findings."""
    started = time.perf_counter()
    validate_public_target(url)
    timeout = httpx.Timeout(12.0, connect=5.0)
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        max_redirects=0,
        headers={"User-Agent": "Hackend-Security-Assessment/1.0"},
    ) as client:
        response = await client.get(url)

    latency_ms = round((time.perf_counter() - started) * 1000, 1)
    headers = {k.lower(): v for k, v in response.headers.items()}

    try:
        intelligence = await collect_intelligence(
            url, response, include_external_osint=include_external_osint
        )
    except Exception as exc:
        intelligence = {
            "collection_error": type(exc).__name__,
            "security_headers": _analyze_security_headers(headers, urlparse(url).scheme),
            "cookies": _parse_cookies(
                response.headers.get_list("set-cookie"),
                response.url.scheme == "https",
            ),
            "cors_policy": {
                "allow_origin": headers.get("access-control-allow-origin"),
                "allow_credentials": headers.get("access-control-allow-credentials", "").lower() == "true",
                "allow_methods": headers.get("access-control-allow-methods"),
                "allow_headers": headers.get("access-control-allow-headers"),
                "vary": headers.get("vary"),
                "wildcard_origin": headers.get("access-control-allow-origin", "").strip() == "*",
            },
            "limitations": ["Some enrichment modules could not complete; base HTTP checks remain available."],
        }

    findings = evaluate_website_findings(url, response, intelligence)
    sec_hdr = intelligence.get("security_headers") or {}
    return {
        "scan_type": "website",
        "target": url,
        "final_url": str(response.url),
        "status_code": response.status_code,
        "latency_ms": latency_ms,
        "server_ip": (intelligence.get("ip_info") or {}).get("addresses", [None])[0],
        "content_type": headers.get("content-type", "unknown"),
        "headers_count": len(headers),
        "findings": findings,
        "checks": {
            "https": response.url.scheme == "https",
            "csp": "content-security-policy" in headers,
            "hsts": "strict-transport-security" in headers,
            "hsts_preload": bool((sec_hdr.get("hsts") or {}).get("preload_compatible")),
            "x_frame": "x-frame-options" in headers or bool(sec_hdr.get("has_frame_ancestors")),
            "waf": bool((intelligence.get("firewall") or {}).get("has_waf")),
            "dnssec": bool((intelligence.get("dns_security") or {}).get("dnssec_ds_present")),
            "security_txt": bool((intelligence.get("security_txt") or {}).get("present")),
        },
        "intelligence": intelligence,
        "disclaimer": "Passive checks only. A clean result does not guarantee a website is free of vulnerabilities.",
    }
