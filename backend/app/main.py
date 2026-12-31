from __future__ import annotations
import ipaddress, json, os, socket, sqlite3, ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
from pathlib import Path
import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field, HttpUrl
from .intelligence import collect_intelligence

DB_PATH = Path(os.getenv("HACKEND_DB", Path(__file__).resolve().parent.parent / "hackend.db"))
app = FastAPI(title="Hackend Security API", version="0.1.0", description="Passive website security assessment API")
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173").split(","), allow_credentials=False, allow_methods=["GET", "POST"], allow_headers=["*"])

class ScanRequest(BaseModel):
    url: HttpUrl
    authorized: bool = Field(description="Confirms the caller owns or is authorized to assess this target")

class ExplainRequest(BaseModel):
    scan_id: int = Field(gt=0)

def db():
    conn = sqlite3.connect(DB_PATH); conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, created_at TEXT NOT NULL, result_json TEXT NOT NULL)")
    return conn

def validate_public_target(url: str):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(400, "Only valid HTTP/HTTPS URLs are accepted")
    host = parsed.hostname.lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal")):
        raise HTTPException(400, "Private and local targets are not allowed by this hosted scanner")
    try:
        addresses = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        for item in addresses:
            ip = ipaddress.ip_address(item[4][0].split("%")[0])
            if not ip.is_global:
                raise HTTPException(400, "Target resolves to a non-public IP address")
    except socket.gaierror:
        raise HTTPException(400, "Target hostname could not be resolved")
    return parsed

async def perform_scan(url: str):
    parsed = validate_public_target(url)
    timeout = httpx.Timeout(12.0, connect=5.0)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, max_redirects=0, headers={"User-Agent":"Hackend-Security-Assessment/0.1"}) as client:
            response = await client.get(url)
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"Unable to fetch target: {type(exc).__name__}")
    headers = {k.lower():v for k,v in response.headers.items()}
    findings=[]
    def add(title, category, severity, asset, detail, fix):
        findings.append({"id":len(findings)+1,"title":title,"category":category,"severity":severity,"asset":asset,"detail":detail,"fix":fix,"status":"Open"})
    checks = [
      ("content-security-policy","Missing Content-Security-Policy","Security Headers","Medium","A CSP header was not observed in the final response.","Define a restrictive Content-Security-Policy and migrate inline scripts to nonces or hashes."),
      ("strict-transport-security","Missing Strict-Transport-Security","Transport Security","Medium","HSTS was not observed. This check is relevant to HTTPS responses.","For HTTPS sites, configure Strict-Transport-Security after confirming all subdomains support HTTPS."),
      ("x-content-type-options","Missing X-Content-Type-Options","Security Headers","Low","The response does not set X-Content-Type-Options.","Set X-Content-Type-Options: nosniff."),
      ("referrer-policy","Missing Referrer-Policy","Privacy Headers","Low","No Referrer-Policy header was observed.","Set an appropriate Referrer-Policy such as strict-origin-when-cross-origin."),
      ("permissions-policy","Missing Permissions-Policy","Browser Hardening","Info","No Permissions-Policy header was observed.","Restrict browser features such as camera, microphone and geolocation when not needed.")]
    for key,title,cat,sev,detail,fix in checks:
        if key not in headers and not (key=="strict-transport-security" and parsed.scheme!="https"):
            add(title,cat,sev,parsed.hostname,detail,fix)
    server=headers.get("server")
    if server: add("Server header reveals software","Information Disclosure","Info","Server response header",f"The server header discloses: {server[:120]}","Consider minimizing server-identifying response headers.")
    powered=headers.get("x-powered-by")
    if powered: add("X-Powered-By header exposed","Information Disclosure","Low","X-Powered-By",f"The response exposes: {powered[:120]}","Remove the X-Powered-By header where possible.")
    cookie_headers=response.headers.get_list("set-cookie")
    for cookie in cookie_headers:
        name=cookie.split("=",1)[0][:80]
        if "secure" not in cookie.lower(): add("Cookie missing Secure attribute","Cookie Security","Low",name,"A Set-Cookie response did not include the Secure attribute.","Set Secure on cookies transmitted over HTTPS.")
        if "httponly" not in cookie.lower(): add("Cookie missing HttpOnly attribute","Cookie Security","Low",name,"A Set-Cookie response did not include HttpOnly.","Set HttpOnly on session cookies that do not need JavaScript access.")
    if response.url.scheme!="https": add("Website does not use HTTPS","Transport Security","High",str(response.url),"The final page URL uses unencrypted HTTP.","Configure HTTPS and redirect HTTP requests to HTTPS.")
    summary={"total":len(findings),"critical":0,"high":sum(x["severity"]=="High" for x in findings),"medium":sum(x["severity"]=="Medium" for x in findings),"low":sum(x["severity"]=="Low" for x in findings),"info":sum(x["severity"]=="Info" for x in findings)}
    try:
        intelligence=await collect_intelligence(url,response)
    except Exception as exc:
        intelligence={"collection_error":type(exc).__name__,"limitations":["Some enrichment modules could not complete; the base HTTP assessment is still available."]}
    def add_intel(title, category, severity, asset, detail, fix):
        findings.append({"id":len(findings)+1,"title":title,"category":category,"severity":severity,"asset":asset,"detail":detail,"fix":fix,"status":"Open"})
    tls=intelligence.get("ssl_certificate") or {}
    if tls.get("days_until_expiry") is not None and tls["days_until_expiry"] < 21:
        add_intel("TLS certificate expires soon","TLS / SSL","High" if tls["days_until_expiry"] < 7 else "Medium",host,f"Certificate expires in {tls['days_until_expiry']} days.","Renew the certificate and verify automated renewal.")
    if tls.get("error"):
        add_intel("TLS certificate details unavailable","TLS / SSL","Info",host,"A verified TLS certificate handshake could not be completed by this scanner.","Check certificate validity, hostname coverage, and TLS reachability.")
    dns_records=intelligence.get("dns_records",{}).get("records",{})
    if dns_records and not dns_records.get("DS"):
        add_intel("DNSSEC delegation record not observed","DNS Security","Low",host,"No DS record was returned for the queried domain.","Consider enabling DNSSEC with your DNS provider and registrar.")
    email=intelligence.get("email_security",{})
    if email.get("mx") and not email.get("spf"):
        add_intel("SPF policy not observed","Email Security","Medium",host,"MX records exist but no SPF TXT policy was observed.","Publish an SPF policy matching your authorized mail senders.")
    if email.get("mx") and not email.get("dmarc"):
        add_intel("DMARC policy not observed","Email Security","Medium",host,"No DMARC record was observed at _dmarc.","Publish a DMARC policy, initially with monitoring if appropriate.")
    if intelligence.get("mixed_content"):
        add_intel("Mixed-content resources observed","Web Privacy","Medium",host,f"{len(intelligence['mixed_content'])} HTTP resource(s) were referenced by an HTTPS page.","Serve all page resources over HTTPS.")
    if intelligence.get("external_scripts_without_sri"):
        add_intel("External scripts without Subresource Integrity","Web Privacy","Low",host,f"{len(intelligence['external_scripts_without_sri'])} external script(s) had no integrity attribute.","Use Subresource Integrity for externally hosted scripts where supported.")
    summary={"total":len(findings),"critical":sum(x["severity"]=="Critical" for x in findings),"high":sum(x["severity"]=="High" for x in findings),"medium":sum(x["severity"]=="Medium" for x in findings),"low":sum(x["severity"]=="Low" for x in findings),"info":sum(x["severity"]=="Info" for x in findings)}
    return {"target":url,"final_url":str(response.url),"status_code":response.status_code,"server_ip":intelligence.get("ip_info",{}).get("addresses",[None])[0],"content_type":headers.get("content-type","unknown"),"headers_count":len(headers),"findings":findings,"summary":summary,"checks":{"https":response.url.scheme=="https","csp":"content-security-policy" in headers,"hsts":"strict-transport-security" in headers,"x_frame":"x-frame-options" in headers or "frame-ancestors" in headers.get("content-security-policy","")},"intelligence":intelligence,"disclaimer":"Passive checks only. A clean result does not prove that a website is secure."}

@app.get("/api/health")
async def health():
    model=os.getenv("OLLAMA_MODEL","llama3.2:3b")
    try:
        async with httpx.AsyncClient(timeout=2) as c:
            r=await c.get(os.getenv("OLLAMA_URL","http://localhost:11434")+"/api/tags"); r.raise_for_status(); names=[m.get("name") for m in r.json().get("models",[])]; available=True
            if model not in names and names: model=names[0]
    except Exception: available=False
    return {"status":"ok","service":"Hackend API","ollama":{"available":available,"model":model if available else "Ollama offline"}}

@app.post("/api/scan")
async def scan(req: ScanRequest):
    if not req.authorized:
        raise HTTPException(403, "Confirm that you own or are authorized to assess this target")
    result=await perform_scan(str(req.url)); created=datetime.now(timezone.utc).isoformat()
    with db() as conn:
        cur=conn.execute("INSERT INTO scans(target,created_at,result_json) VALUES(?,?,?)",(result["target"],created,json.dumps(result)))
        scan_id=cur.lastrowid
    return {"id":scan_id,"created_at":created,**result}

@app.get("/api/scans")
def scans():
    with db() as conn: rows=conn.execute("SELECT id,target,created_at,result_json FROM scans ORDER BY id DESC LIMIT 50").fetchall()
    items=[]
    for row in rows:
        data=json.loads(row["result_json"]); items.append({"id":row["id"],"target":row["target"],"created_at":row["created_at"],"summary":data.get("summary",{})})
    return {"items":items}

@app.post("/api/ai/explain")
async def explain(req: ExplainRequest):
    with db() as conn: row=conn.execute("SELECT result_json FROM scans WHERE id=?",(req.scan_id,)).fetchone()
    if not row: raise HTTPException(404,"Scan not found")
    result=json.loads(row["result_json"]); base=os.getenv("OLLAMA_URL","http://localhost:11434"); model=os.getenv("OLLAMA_MODEL","llama3.2:3b")
    prompt="Explain these passive website security findings for a developer. Prioritize fixes, distinguish observations from confirmed vulnerabilities, and do not invent evidence.\\n"+json.dumps(result["findings"])
    try:
        async with httpx.AsyncClient(timeout=90) as client:
            r=await client.post(base+"/api/generate",json={"model":model,"prompt":prompt,"stream":False}); r.raise_for_status(); answer=r.json().get("response","")
        return {"model":model,"explanation":answer}
    except httpx.HTTPError: raise HTTPException(503,"Ollama is unavailable. Start Ollama and pull a local model first.")

@app.get("/api/reports/{scan_id}.pdf")
def report(scan_id:int):
    with db() as conn: row=conn.execute("SELECT target,created_at,result_json FROM scans WHERE id=?",(scan_id,)).fetchone()
    if not row: raise HTTPException(404,"Scan not found")
    from io import BytesIO
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    data=json.loads(row["result_json"]); buff=BytesIO(); pdf=canvas.Canvas(buff,pagesize=A4); w,h=A4; y=h-48
    pdf.setTitle("Hackend Security Assessment")
    pdf.setFont("Helvetica-Bold",18); pdf.drawString(42,y,"HACKEND | Security Assessment"); y-=30
    pdf.setFont("Helvetica",10); pdf.drawString(42,y,"Target: "+row["target"][:95]); y-=16; pdf.drawString(42,y,"Generated: "+row["created_at"]); y-=24
    pdf.setFont("Helvetica-Bold",12); pdf.drawString(42,y,"Summary"); y-=18; pdf.setFont("Helvetica",10)
    for k,v in data["summary"].items(): pdf.drawString(48,y,f"{k.title()}: {v}"); y-=14
    y-=12; pdf.setFont("Helvetica-Bold",12); pdf.drawString(42,y,"Findings"); y-=20
    for f in data["findings"]:
        if y<100: pdf.showPage(); y=h-48
        pdf.setFont("Helvetica-Bold",10); pdf.drawString(42,y,f"[{f['severity']}] {f['title'][:85]}"); y-=14
        pdf.setFont("Helvetica",9)
        for line in (f["detail"][:180],"Recommendation: "+f["fix"][:180]): pdf.drawString(48,y,line[:115]); y-=13
        y-=8
    pdf.setFont("Helvetica-Oblique",8); pdf.drawString(42,35,"Passive assessment only. Findings require manual validation; no scan guarantees security.")
    pdf.save(); return Response(buff.getvalue(),media_type="application/pdf",headers={"Content-Disposition":f"attachment; filename=hackend-scan-{scan_id}.pdf"})

@app.get("/")
def root(): return {"service":"Hackend Security API","docs":"/docs","health":"/api/health"}
