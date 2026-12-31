# Hackend API

FastAPI service for passive website posture checks.

Install dependencies with `pip install -r requirements.txt`, then run `uvicorn app.main:app --reload --port 8000` from this directory. API docs are available at `/docs`.

The scanner checks the final HTTP response's security headers, cookie attributes, HTTPS usage and server disclosure. It does not exploit vulnerabilities, crawl authenticated areas, run port scans or validate application logic. Automatic redirects are disabled to reduce SSRF risk. Private/local DNS destinations are rejected. Use only with explicit authorization.

Set `OLLAMA_URL` and `OLLAMA_MODEL` to enable local explanations. SQLite history is stored in `hackend.db` by default.
