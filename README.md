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
