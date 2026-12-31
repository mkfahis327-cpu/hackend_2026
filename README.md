# Hackend 2026 — Unified Security Operations Platform

Unified defensive security assessment platform combining:
1. **Hackend 2026** — SSRF-safe FastAPI backend, SQLite persistence, ReportLab PDF export, and React 19 dashboard.
2. **Web Check** — Modular passive website intelligence (HTTP security headers, CSP & HSTS preload evaluation, 30+ passive WAF signatures, cookie flag audits, TLS certificate inspection, DNS/DNSSEC/CAA records, email posture MX/SPF/DMARC, mixed content, SRI, `security.txt`, and optional RDAP WHOIS / Certificate Transparency OSINT).
3. **Hackend_26** — Bounded in-memory ZIP software package scanner (detecting leaked secrets, private keys, unsafe deserialization, and dependency manifests without code execution).
4. **VulnAI** — Local AI Control Center (Ollama / Magnitude / OpenAI-compatible loopback provider probing, inference latency/tok-s telemetry), interactive Vulnerability Lab, Findings triage register, and Hugging Face Hub model discovery.

## Website Assessment Workflow

- **Passive assessment:** Submit an authorized public website URL to inspect HTTP security headers, cookie flags, observed CORS response policy, HTTPS/mixed content, and common implementation-disclosure headers. Findings label directly observed evidence separately from potential static/heuristic vulnerabilities; an observation is not proof of exploitability. No exploit payloads or authenticated crawling are performed.
- **AI security translator:** Ask the configured local Ollama model to explain a finding's observed evidence, likely impact, severity, and remediation. The response is advisory; the scanner evidence and severity remain visible separately.
- **Guided remediation:** Website findings include selected server configuration examples and links to relevant vendor or security documentation. Adapt examples to your stack and verify them in a test environment.
- **Continuous improvement:** Website history compares each scan to the preceding scan for the same URL and reports new, resolved, and repeated findings plus observed security-configuration changes. Use “Verify fix with a new scan” to run an explicitly confirmed passive re-assessment.
- **Source inspection:** The Software & Code Scanner accepts ZIP archives, multiple source files, or a folder selection, plus a small-snippet inspector for focused review. Source is inspected in memory and never executed; static matches require manual review.
- **Project workspaces:** Save a bounded set of source files in a managed local project, browse and scan them again, and review proposed code patches before explicitly approving them. Patch approval changes only the managed project copy.
- **Local OpenCode investigations:** Optionally connect to an OpenCode server on loopback to review a finding in Plan mode. The integration denies edits and shell commands and only permits read-only permission approvals.
- **AI Control Center:** Inventory local Ollama, Magnitude, or custom OpenAI-compatible models; assign models to analysis roles; run a repeatable synthetic lab benchmark; and inspect inference telemetry.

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

See [FEATURES.md](./FEATURES.md) for a detailed overview of the platform capabilities and limitations.

Project workspace uploads are constrained (50 supported files, 1 MB per file, 5 MB combined); ZIP limits and local storage configuration are documented in [FEATURES.md](./FEATURES.md). OpenCode is optional and must be available locally at `http://127.0.0.1:4096` or another loopback-only `OPENCODE_URL`. Provider and model endpoints must be local/loopback; benchmark results are synthetic and advisory.

### Tests & Build
```powershell
cd backend
pytest -q
cd ../frontend
npm run build
```

## Safety & Authorization
Only assess targets or source archives you own or have explicit permission to inspect. Website scanning enforces public-IP SSRF checks, ZIP inspection operates strictly in memory without executing uploaded files, and local AI endpoints are restricted to loopback addresses.
