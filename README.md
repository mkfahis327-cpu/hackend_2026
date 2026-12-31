# Hackend 2026 — Unified Security Operations Platform

Unified defensive security assessment platform combining:
1. **Hackend 2026** — SSRF-safe FastAPI backend, SQLite persistence, ReportLab PDF export, and React 19 dashboard.
2. **Web Check** — Modular passive website intelligence (HTTP security headers, CSP & HSTS preload evaluation, 30+ passive WAF signatures, cookie flag audits, TLS certificate inspection, DNS/DNSSEC/CAA records, email posture MX/SPF/DMARC, mixed content, SRI, `security.txt`, and optional RDAP WHOIS / Certificate Transparency OSINT).
3. **Hackend_26** — Bounded in-memory ZIP software package scanner (detecting leaked secrets, private keys, unsafe deserialization, and dependency manifests without code execution).
4. **VulnAI** — Local AI Control Center (Ollama / Magnitude / OpenAI-compatible loopback provider probing, inference latency/tok-s telemetry), interactive Vulnerability Lab, Findings triage register, and Hugging Face Hub model discovery.

## Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| Frontend | React 19 + Vite | Security operations dashboard |
| UI | Lucide React | Icons and risk visualizations |
| Backend | Python + FastAPI | Unified scanner & AI REST API |
| Database | SQLite | Scan history and normalized findings register |
| HTTP | HTTPX | Async SSRF-guarded website requests, OSINT, HF Hub & Ollama |
| Validation | Pydantic | Input and output schema validation |
| AI | Ollama | Local explanations, remediation fixes & structured JSON hypotheses |
| Reports | ReportLab | Multi-page PDF export (+ Markdown & JSON) |
| Testing | Pytest | Automated backend test suite |

## Run Locally

### Backend
```powershell
cd backend
.\.venv\Scripts\Activate.ps1   # or: python -m venv .venv && pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### Frontend
```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. API docs live at `http://localhost:8000/docs`.

### Tests & Build
```powershell
cd backend
pytest -q
cd ../frontend
npm run build
```

## Safety & Authorization
Only assess targets or source archives you own or have explicit permission to inspect. Website scanning enforces public-IP SSRF checks, ZIP inspection operates strictly in memory without executing uploaded files, and local AI endpoints are restricted to loopback addresses.
