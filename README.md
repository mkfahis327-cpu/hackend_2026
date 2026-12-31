# Hackend 2026

AI-assisted website security assessment dashboard inspired by the information architecture of [Web Check](https://github.com/Lissy93/web-check), built with React 19 + Vite and FastAPI.

## Stack
- Frontend: React 19, Vite, Lucide React
- Backend: Python, FastAPI, HTTPX, Pydantic, SQLite
- AI: Ollama (optional, local-only explanations)
- Reports: ReportLab PDF
- Tests: Pytest

## Run locally

### Backend
```bash
cd backend
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. The API runs at http://localhost:8000.

## Safety
Only assess websites you own or have explicit permission to test. The initial scanner performs passive HTTP/DNS/TLS/header checks and does not exploit vulnerabilities, brute-force, or run intrusive port scans. Public deployments should add authentication, strict egress controls, rate limits and domain ownership verification.


## Current assessment features

- URL-based passive website assessment with an explicit authorization confirmation.
- Security-header, cookie-attribute, HTTPS and server-disclosure observations.
- Web Check-inspired website intelligence summary (HTTP response metadata and key header checks).
- Severity-grouped findings, scan history, local Ollama explanations and PDF export.
- API documentation at `/docs`.

The current implementation is an MVP, not a full replacement for Web Check. It does not yet perform active port scanning, crawling, DNS record enumeration, certificate-chain analysis, traceroute, or technology fingerprinting. These should be added as separate, carefully scoped modules with authorization and network-safety controls.


## Web Check-inspired inspection coverage

The passive assessment now includes modular results for:

- **Network and domain:** resolved public IP addresses, A/AAAA/CNAME/MX/NS/TXT/CAA/DS DNS records, and DNSSEC/CAA observations.
- **TLS and transport:** certificate subject/issuer, validity dates, expiry window, negotiated TLS version and cipher, redirect chain, HTTPS and response headers.
- **Website surface:** robots.txt, sitemap URLs, security.txt, same-host linked pages, page title and metadata, Open Graph/Twitter tags.
- **Technology and privacy:** conservative HTML/header technology fingerprints, third-party script hostnames, mixed-content references, and external scripts without Subresource Integrity.
- **Email posture:** MX, SPF and DMARC observations.
- **Security reporting:** severity observations, local Ollama explanations, SQLite scan history and PDF export.

Install `dnspython` through the backend requirements to enable DNS enrichment. Checks that depend on external commercial APIs, browser automation, or intrusive network probing are intentionally not simulated. Port scanning, traceroute, vulnerability exploitation, authenticated crawling, global reputation lookups, and Lighthouse audits are not currently implemented. The application should be deployed behind authentication, rate limiting, and network egress controls before exposing it to other users.
