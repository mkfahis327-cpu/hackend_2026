# Hackend API

FastAPI service for passive website posture checks.

Install dependencies with `pip install -r requirements.txt`, then run `uvicorn app.main:app --reload --port 8000` from this directory. API docs are available at `/docs`.

The scanner checks the final HTTP response's security headers, cookie attributes, observed CORS policy, HTTPS/mixed content, and common server/framework disclosure headers. Website history can compare consecutive scans of the same URL. It does not exploit vulnerabilities, crawl authenticated areas, run port scans or validate application logic. Automatic redirects are disabled to reduce SSRF risk. Private/local DNS destinations are rejected. Use only with explicit authorization.

Software inspection accepts a ZIP archive or up to 50 authorized source files in a single request (5 MB combined limit), and supports individual snippet scans. Folder uploads are submitted as relative file paths by the browser. Files are inspected in memory; scanner rules do not execute uploaded code.

Set `OLLAMA_URL` and `OLLAMA_MODEL` to enable local explanations. The default model is `qwen2.5-coder:3b`; install it with `ollama pull qwen2.5-coder:3b` or select another locally installed model in Settings. SQLite history is stored in `hackend.db` by default.
