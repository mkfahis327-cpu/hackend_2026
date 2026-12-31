from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

try:
    import dns.resolver
except ImportError:  # DNS enrichment is marked unavailable when dnspython is absent.
    dns = None


class PageSignals(HTMLParser):
    def __init__(self):
        super().__init__()
        self.meta = []
        self.links = []
        self.scripts = []
        self.resources = []
        self.title = False
        self.title_text = []
        self.in_title = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self.in_title = True
        if tag == "meta":
            self.meta.append({"name": a.get("name") or a.get("property") or a.get("http-equiv"), "content": a.get("content", "")})
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        if tag in {"img", "iframe", "link", "source"}:
            key = "href" if tag == "link" else "src"
            if a.get(key):
                self.resources.append({"tag": tag, "url": a[key], "integrity": a.get("integrity")})

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title_text.append(data)


def _dns_records(host: str):
    result = {}
    if dns is None:
        return {"available": False, "reason": "Install dnspython to enable DNS record enrichment."}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3
    for kind in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "DS"):
        try:
            answers = resolver.resolve(host, kind, raise_on_no_answer=False)
            result[kind] = [str(x).strip('"') for x in answers] if answers.rrset else []
        except Exception:
            result[kind] = []
    return {"available": True, "records": result}


def _tls_info(host: str, port: int):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=4) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as sock:
            cert = sock.getpeercert()
            subject = dict(x[0] for x in cert.get("subject", []))
            issuer = dict(x[0] for x in cert.get("issuer", []))
            expires = cert.get("notAfter")
            return {
                "version": sock.version(),
                "cipher": sock.cipher()[0] if sock.cipher() else None,
                "subject": subject.get("commonName"),
                "issuer": issuer.get("commonName") or issuer.get("organizationName"),
                "not_before": cert.get("notBefore"),
                "not_after": expires,
                "subject_alt_names": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:40],
                "days_until_expiry": (datetime.strptime(expires, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days if expires else None,
            }


async def _get(client: httpx.AsyncClient, url: str):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    try:
        infos = await asyncio.to_thread(socket.getaddrinfo, parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), 0, socket.SOCK_STREAM)
        if any(not ipaddress.ip_address(x[4][0].split("%")[0]).is_global for x in infos):
            return None
        return await client.get(url)
    except Exception:
        return None


async def collect_intelligence(url: str, response: httpx.Response):
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    dns_data = await asyncio.to_thread(_dns_records, host)
    tls_data = None
    if parsed.scheme == "https":
        try:
            tls_data = await asyncio.to_thread(_tls_info, host, port)
        except Exception as exc:
            tls_data = {"error": type(exc).__name__}

    async with httpx.AsyncClient(timeout=httpx.Timeout(7, connect=3), follow_redirects=False,
        headers={"User-Agent": "Hackend-Security-Assessment/1.0"}) as client:
        # Record the observed redirect chain without following a redirect to a private network.
        redirects = []
        current = url
        for _ in range(8):
            r = await _get(client, current)
            if r is None:
                break
            redirects.append({"url": current, "status": r.status_code, "location": r.headers.get("location")})
            if r.status_code not in (301, 302, 303, 307, 308) or not r.headers.get("location"):
                break
            current = urljoin(current, r.headers["location"])
        origin = f"{parsed.scheme}://{parsed.netloc}"
        robots_r, sitemap_r, security_r = await asyncio.gather(
            _get(client, origin + "/robots.txt"),
            _get(client, origin + "/sitemap.xml"),
            _get(client, origin + "/.well-known/security.txt"),
        )

    page = PageSignals()
    body = response.text[:1_500_000]
    try:
        page.feed(body)
    except Exception:
        pass
    meta = {str(x["name"]).lower(): x["content"] for x in page.meta if x.get("name")}
    scripts = [urljoin(str(response.url), x) for x in page.scripts[:100]]
    trackers = sorted({urlparse(x).hostname for x in scripts if urlparse(x).hostname and not urlparse(x).hostname.endswith(host)})
    mixed = [x for x in page.resources if str(response.url).startswith("https://") and urlparse(urljoin(str(response.url), x["url"])).scheme == "http"]
    missing_sri = [x["url"] for x in page.resources if x["tag"] == "script" and urlparse(urljoin(str(response.url), x["url"])).hostname != host and not x.get("integrity")]
    headers = {k.lower(): v for k, v in response.headers.items()}
    tech = []
    fingerprints = [
        ("WordPress", r"wp-content|wp-includes"),
        ("Next.js", r"__NEXT_DATA__|/_next/"),
        ("React", r"react(?:\.production)?\.min\.js|data-reactroot"),
        ("Vue.js", r"vue(?:\.runtime)?\.min\.js|data-v-[a-f0-9]"),
        ("Drupal", r"drupalSettings|/sites/default/files"),
        ("Shopify", r"cdn\.shopify\.com|Shopify\.theme"),
        ("Laravel", r"laravel_session"),
        ("Cloudflare", r"cf-ray|__cf_bm"),
    ]
    for name, pattern in fingerprints:
        if re.search(pattern, body, re.I) or (name == "Cloudflare" and "cf-ray" in headers):
            tech.append(name)

    records = dns_data.get("records", {}) if dns_data.get("available") else {}
    txt = " ".join(records.get("TXT", []))
    email = {
        "mx": records.get("MX", []),
        "spf": [x for x in records.get("TXT", []) if "v=spf1" in x.lower()],
        "dmarc": [],
        "dkim_note": "DKIM selectors are provider-specific; no selector guessing was performed.",
    }
    if dns is not None:
        try:
            dmarc = dns.resolver.resolve("_dmarc." + host, "TXT", lifetime=3)
            email["dmarc"] = [str(x).strip('"') for x in dmarc]
        except Exception:
            pass

    sitemap_urls = []
    if sitemap_r is not None and sitemap_r.status_code == 200:
        sitemap_urls = re.findall(r"<loc>\\s*(.*?)\\s*</loc>", sitemap_r.text[:500000], re.I)[:100]
    links = []
    for href in page.links:
        absolute = urljoin(str(response.url), href)
        p = urlparse(absolute)
        if p.scheme in ("http", "https") and p.hostname == host and absolute not in links:
            links.append(absolute)
        if len(links) >= 100:
            break

    return {
        "ip_info": {"hostname": host, "addresses": sorted({x[4][0] for x in await asyncio.to_thread(socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM)}), "address_type": "public"},
        "dns_records": dns_data,
        "ssl_certificate": tls_data,
        "redirect_chain": redirects,
        "crawl_rules": {"status": robots_r.status_code if robots_r else None, "content": robots_r.text[:12000] if robots_r and robots_r.status_code == 200 else None},
        "sitemap": {"status": sitemap_r.status_code if sitemap_r else None, "urls": sitemap_urls},
        "security_txt": {"status": security_r.status_code if security_r else None, "content": security_r.text[:8000] if security_r and security_r.status_code == 200 else None},
        "page_metadata": {"title": "".join(page.title_text).strip()[:300], "description": meta.get("description"), "canonical": next((x["content"] for x in page.meta if (x.get("name") or "").lower() == "canonical"), None), "open_graph": {k: v for k, v in meta.items() if k.startswith("og:") or k.startswith("twitter:")}},
        "tech_stack": tech,
        "trackers": trackers,
        "mixed_content": mixed[:100],
        "external_scripts_without_sri": missing_sri[:100],
        "linked_pages": links,
        "email_security": email,
        "dns_security": {"dnssec_ds_records": records.get("DS", []), "dnssec_ds_present": bool(records.get("DS")), "caa_records": records.get("CAA", [])},
        "http_details": {"http_version": response.http_version, "status_code": response.status_code, "content_length": len(response.content), "content_type": headers.get("content-type"), "cache_control": headers.get("cache-control"), "server": headers.get("server")},
        "limitations": ["Passive HTTP/DNS/TLS enrichment only.", "No port scanning, traceroute, exploit checks, authenticated crawling, third-party reputation lookups, or Lighthouse browser audit are performed."],
    }
