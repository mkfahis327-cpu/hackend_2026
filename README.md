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
