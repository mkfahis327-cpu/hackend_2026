"""Unified Hackend Security API combining Website Intelligence (Web Check),
Software ZIP / Vulnerability Lab Static Scanning, Local Ollama AI Control,
Hugging Face Discovery, SQLite Persistence, and ReportLab PDF Export.
"""
from __future__ import annotations

import base64
import os
import time
from email.parser import BytesParser
from email.policy import default as email_policy
from pathlib import Path, PurePosixPath
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from .ai_service import (
    analyze_single_finding_with_ollama,
    check_ollama_health,
    explain_scan_with_ollama,
    fetch_hf_model_detail,
    fetch_hf_models,
    get_system_hardware,
    run_inference_chat,
    test_local_provider,
    validate_loopback_url,
)
from .ai_benchmark import run_model_benchmark
from .cve_service import (
    correlate_findings_to_cwe,
    query_osv_dependencies,
    search_nvd_cves,
)
from .database import (
    delete_custom_threat,
    delete_ai_role_assignment,
    delete_scan,
    compare_website_scan,
    get_scan,
    list_custom_threats,
    list_findings,
    list_scans,
    save_custom_threat,
    save_scan,
    update_finding_ai,
    update_finding_status,
    get_inference_metrics,
    get_opencode_session,
    get_project,
    list_ai_role_assignments,
    list_model_benchmarks,
    list_opencode_sessions,
    list_projects,
    save_ai_role_assignment,
    save_inference_event,
    save_opencode_session,
    update_scan_ai,
)
from .intelligence import perform_website_scan
from .intelligence import validate_public_target as _validate_public_target
from .models import (
    AnalyzeFindingRequest,
    AiRoleAssignmentRequest,
    CodeScanRequest,
    CodeFilesScanRequest,
    CustomThreatCreate,
    CveQueryRequest,
    ExplainRequest,
    FindingStatusUpdate,
    InferenceChatRequest,
    ModelBenchmarkRequest,
    OpenCodeInvestigationRequest,
    OpenCodePermissionReply,
    OsvCheckRequest,
    ProjectCreateRequest,
    ProjectPatchRequest,
    ProjectScanRequest,
    ProviderTestRequest,
    ScanRequest,
    SoftwareJsonScanRequest,
    summarize_findings,
)
from .opencode_service import (
    OpenCodeServiceError,
    check_opencode_health,
    get_investigation_response,
    get_pending_permissions,
    respond_to_permission,
    submit_investigation,
)
from .project_workspace import (
    ProjectConflictError,
    create_project,
    create_project_from_zip,
    create_reviewable_patch,
    decide_project_patch,
    delete_project_workspace,
    project_files,
    project_patches,
    read_project_file,
    source_files_for_scan,
    validate_project_id,
)
from .reports import build_json_report, build_markdown_report, build_pdf_report
from .software_scanner import (
    MAX_ARCHIVE_BYTES,
    ALLOWED_EXTENSIONS,
    VULNERABILITY_LAB_TARGETS,
    scan_code_text,
    scan_software_archive,
)
from .threat_lab import WEBSITE_THREAT_MODULES, build_threat_proof_lookup


app = FastAPI(
    title="Hackend Unified Security API",
    version="1.0.0",
    description="Unified Website Intelligence, Static Software & Lab Scanner, Local Ollama AI, and PDF Reporting API.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000",
    ).split(","),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

AI_ROLES = {
    "security_analyst",
    "code_reviewer",
    "report_writer",
    "second_opinion",
}


def validate_public_target(url: str):
    """SSRF target guard returning HTTP 400 on invalid, local, or private targets."""
    try:
        return _validate_public_target(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/")
def root():
    return {
        "service": "Hackend Unified Security API",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/api/health",
    }


@app.get("/api/health")
async def health():
    ollama = await check_ollama_health()
    return {
        "status": "ok",
        "service": "Hackend Unified Security API",
        "system": get_system_hardware(),
        "ollama": {
            "available": ollama["available"],
            "model": ollama["model"],
            "models": ollama["models"],
            "base_url": ollama["base_url"],
        },
    }


@app.get("/api/system/compatibility")
def system_compatibility():
    hw = get_system_hardware()
    return {"system": hw}


@app.post("/api/scan")
async def scan_website(req: ScanRequest):
    if not req.authorized:
        raise HTTPException(403, "Confirm that you own or are authorized to assess this target.")
    url = str(req.url)
    validate_public_target(url)
    try:
        result = await perform_website_scan(url, include_external_osint=req.include_external_osint)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"Unable to fetch target: {type(exc).__name__}") from exc

    summary = summarize_findings(result["findings"])
    result["summary"] = summary
    scan_id, created_at, persisted_findings = save_scan(
        scan_type="website",
        target=result["target"],
        summary=summary,
        result=result,
        findings=result["findings"],
    )
    return {
        **result,
        "id": scan_id,
        "created_at": created_at,
        "findings": persisted_findings,
    }


def _parse_multipart_stdlib(content_type: str, body: bytes) -> tuple[str, bytes, bool]:
    """Parse multipart/form-data cleanly using stdlib when python-multipart is absent."""
    raw_msg = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1") + body
    msg = BytesParser(policy=email_policy).parsebytes(raw_msg)
    if not msg.is_multipart():
        raise HTTPException(400, "Invalid multipart upload payload.")
    filename = "upload.zip"
    data = b""
    authorized = False
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if name == "file":
            filename = Path(part.get_filename() or "upload.zip").name
            payload = part.get_payload(decode=True)
            data = payload if isinstance(payload, bytes) else b""
        elif name == "authorized":
            val = part.get_content() if hasattr(part, "get_content") else part.get_payload()
            authorized = str(val).strip().lower() in {"true", "1", "yes", "on"}
    return filename, data, authorized


def _parse_project_zip_multipart(
    content_type: str,
    body: bytes,
) -> tuple[str, str, bytes, bool]:
    raw_msg = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1") + body
    msg = BytesParser(policy=email_policy).parsebytes(raw_msg)
    if not msg.is_multipart():
        raise HTTPException(400, "Invalid project ZIP upload payload.")
    name = "Uploaded project"
    filename = "project.zip"
    data = b""
    authorized = False
    for part in msg.iter_parts():
        field_name = part.get_param("name", header="content-disposition")
        if field_name == "file":
            filename = Path(part.get_filename() or "project.zip").name
            payload = part.get_payload(decode=True)
            data = payload if isinstance(payload, bytes) else b""
        elif field_name == "name":
            value = part.get_content() if hasattr(part, "get_content") else part.get_payload()
            name = str(value).strip() or name
        elif field_name == "authorized":
            value = part.get_content() if hasattr(part, "get_content") else part.get_payload()
            authorized = str(value).strip().lower() in {"true", "1", "yes", "on"}
    return name, filename, data, authorized


@app.post("/api/software-scans")
async def create_software_scan(request: Request):
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        raw_json = await request.json()
        payload = SoftwareJsonScanRequest.model_validate(raw_json)
        authorized = payload.authorized
        filename = Path(payload.filename).name
        try:
            data = base64.b64decode(payload.content_base64, validate=True)
        except Exception as exc:
            raise HTTPException(400, "Invalid base64 ZIP content.") from exc
    elif "multipart/form-data" in content_type:
        body = await request.body()
        if len(body) > MAX_ARCHIVE_BYTES + 1024 * 1024:
            raise HTTPException(400, "Archive exceeds the 20 MB upload limit.")
        filename, data, authorized = _parse_multipart_stdlib(request.headers.get("content-type", ""), body)
    else:
        raise HTTPException(415, "Submit multipart/form-data or application/json.")

    if not authorized:
        raise HTTPException(403, "Confirm that you own or are authorized to inspect this software.")
    if not filename.lower().endswith(".zip"):
        raise HTTPException(400, "Upload a .zip source-code archive. Executables are not run or analyzed.")
    if len(data) > MAX_ARCHIVE_BYTES:
        raise HTTPException(400, "Archive exceeds the 20 MB upload limit.")
    try:
        result = scan_software_archive(filename, data)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    summary = summarize_findings(result["findings"])
    result["summary"] = summary
    scan_id, created_at, persisted_findings = save_scan(
        scan_type="software",
        target=filename,
        summary=summary,
        result=result,
        findings=result["findings"],
    )
    return {
        **result,
        "id": scan_id,
        "created_at": created_at,
        "findings": persisted_findings,
    }


@app.get("/api/lab/targets")
def get_lab_targets():
    return {"targets": VULNERABILITY_LAB_TARGETS}


@app.get("/api/lab/threats")
def get_lab_threats():
    custom = list_custom_threats()
    return {
        "threats": [*WEBSITE_THREAT_MODULES, *custom],
        "rule_to_threat": build_threat_proof_lookup(),
    }


@app.post("/api/lab/threats")
def add_lab_threat(req: CustomThreatCreate):
    created = save_custom_threat(req.model_dump())
    return created


@app.delete("/api/lab/threats/{db_id}")
def remove_lab_threat(db_id: int):
    if not delete_custom_threat(db_id):
        raise HTTPException(404, "Custom threat not found")
    return {"deleted": True, "id": db_id}


@app.get("/api/cve/correlate")
def cve_correlate(scan_id: Optional[int] = Query(default=None, gt=0)):
    if scan_id is not None:
        scan = get_scan(scan_id)
        if not scan:
            raise HTTPException(404, "Scan not found")
        return correlate_findings_to_cwe(scan.get("findings") or [], scan=scan)
    findings = list_findings(limit=200)
    return correlate_findings_to_cwe(findings, scan=None)


@app.post("/api/cve/search")
async def cve_search(req: CveQueryRequest):
    try:
        return await search_nvd_cves(req.query, limit=req.limit)
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"NIST NVD CVE API unreachable: {type(exc).__name__}") from exc


@app.post("/api/cve/osv")
async def cve_osv_check(req: OsvCheckRequest):
    try:
        return await query_osv_dependencies([p.model_dump() for p in req.packages])
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"OSV.dev API unreachable: {type(exc).__name__}") from exc


@app.post("/api/scans/code")
def scan_code_snippet(req: CodeScanRequest):
    if not req.authorized:
        raise HTTPException(403, "Confirm authorization before inspecting code snippets.")
    findings = scan_code_text(req.filename, req.code, source_label="Lab static scanner")
    summary = summarize_findings(findings)
    result = {
        "scan_type": "lab",
        "target": req.name,
        "target_id": req.target_id,
        "filename": req.filename,
        "summary": summary,
        "findings": findings,
        "limitations": [
            "Deterministic pattern rules only. Snippets are never executed.",
        ],
    }
    scan_id, created_at, persisted_findings = save_scan(
        scan_type="lab",
        target=f"{req.name} ({req.filename})",
        summary=summary,
        result=result,
        findings=findings,
    )
    return {
        **result,
        "id": scan_id,
        "created_at": created_at,
        "findings": persisted_findings,
    }


@app.post("/api/scans/files")
def scan_source_files(req: CodeFilesScanRequest):
    if not req.authorized:
        raise HTTPException(403, "Confirm that you own or are authorized to inspect these source files.")

    total_bytes = sum(len(file.code.encode("utf-8")) for file in req.files)
    if total_bytes > 5 * 1024 * 1024:
        raise HTTPException(400, "Combined source files exceed the 5 MB inspection limit.")

    findings = []
    scanned_files = []
    for file in req.files:
        path = PurePosixPath(file.filename)
        if (
            path.is_absolute()
            or ".." in path.parts
            or "\\" in file.filename
            or (path.parts and path.parts[0].endswith(":"))
        ):
            raise HTTPException(400, f"Unsafe relative file path: {file.filename}")
        if path.suffix.lower() not in ALLOWED_EXTENSIONS and path.name.lower() != ".env":
            raise HTTPException(400, f"Unsupported source file type: {file.filename}")
        findings.extend(
            scan_code_text(file.filename, file.code, source_label="Uploaded source files static scanner")
        )
        scanned_files.append(file.filename)

    summary = summarize_findings(findings)
    result = {
        "scan_type": "lab",
        "target": req.name,
        "summary": summary,
        "findings": findings,
        "scanned_files": scanned_files,
        "file_count": len(scanned_files),
        "limitations": [
            "Deterministic static pattern rules only. Source files are never executed.",
            "Potential findings require manual review in context.",
        ],
    }
    scan_id, created_at, persisted_findings = save_scan(
        scan_type="lab",
        target=req.name,
        summary=summary,
        result=result,
        findings=findings,
    )
    return {
        **result,
        "id": scan_id,
        "created_at": created_at,
        "findings": persisted_findings,
    }


@app.get("/api/projects")
def get_projects():
    return {"items": list_projects()}


@app.post("/api/projects")
def create_managed_project(req: ProjectCreateRequest):
    if not req.authorized:
        raise HTTPException(403, "Confirm that you own or are authorized to manage these source files.")
    try:
        return create_project(req.name, req.files)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/projects/zip")
async def create_managed_project_from_zip(request: Request):
    content_type = (request.headers.get("content-type") or "").lower()
    if "multipart/form-data" not in content_type:
        raise HTTPException(415, "Submit a ZIP project as multipart/form-data.")
    body = await request.body()
    if len(body) > MAX_ARCHIVE_BYTES + 1024 * 1024:
        raise HTTPException(400, "Archive exceeds the 20 MB upload limit.")
    name, filename, data, authorized = _parse_project_zip_multipart(
        request.headers.get("content-type", ""),
        body,
    )
    if not authorized:
        raise HTTPException(403, "Confirm that you own or are authorized to manage this source archive.")
    try:
        return create_project_from_zip(name, filename, data)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/api/projects/{project_id}")
def get_managed_project(project_id: str):
    try:
        safe_id = validate_project_id(project_id)
        project = get_project(safe_id)
        if not project:
            raise HTTPException(404, "Project not found.")
        return {
            **project,
            "files": project_files(safe_id),
            "patches": project_patches(safe_id),
        }
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/projects/{project_id}/files")
def get_managed_project_files(project_id: str):
    try:
        return {"items": project_files(project_id)}
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/projects/{project_id}/file")
def get_managed_project_file(project_id: str, path: str = Query(..., min_length=1, max_length=240)):
    try:
        return read_project_file(project_id, path)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.post("/api/projects/{project_id}/scan")
def scan_managed_project(project_id: str, req: ProjectScanRequest):
    if not req.authorized:
        raise HTTPException(403, "Confirm authorization before scanning this managed project.")
    try:
        safe_id = validate_project_id(project_id)
        project = get_project(safe_id)
        if not project:
            raise HTTPException(404, "Project not found.")
        files = source_files_for_scan(safe_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc

    findings = []
    for filename, code in files:
        findings.extend(
            scan_code_text(filename, code, source_label="Managed project static scanner")
        )
    summary = summarize_findings(findings)
    result = {
        "scan_type": "software",
        "target": project["name"],
        "project_id": safe_id,
        "summary": summary,
        "findings": findings,
        "scanned_files": [filename for filename, _ in files],
        "file_count": len(files),
        "limitations": [
            "Deterministic static pattern rules only. Source files are never executed.",
            "Potential findings require manual review in project context.",
        ],
    }
    scan_id, created_at, persisted_findings = save_scan(
        scan_type="software",
        target=project["name"],
        summary=summary,
        result=result,
        findings=findings,
    )
    return {
        **result,
        "id": scan_id,
        "created_at": created_at,
        "findings": persisted_findings,
    }


@app.delete("/api/projects/{project_id}")
def remove_managed_project(project_id: str):
    try:
        delete_project_workspace(project_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc
    return {"deleted": True, "id": project_id}


@app.get("/api/projects/{project_id}/patches")
def get_managed_project_patches(project_id: str):
    try:
        return {"items": project_patches(project_id)}
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.post("/api/projects/{project_id}/patches")
def propose_managed_project_patch(project_id: str, req: ProjectPatchRequest):
    try:
        return create_reviewable_patch(
            project_id,
            req.file_path,
            req.original_content,
            req.proposed_content,
            req.explanation,
            req.finding_id,
        )
    except ProjectConflictError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.post("/api/projects/{project_id}/patches/{patch_id}/{decision}")
def review_managed_project_patch(project_id: str, patch_id: str, decision: str):
    try:
        return decide_project_patch(project_id, patch_id, decision)
    except ProjectConflictError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/opencode/health")
async def opencode_health():
    try:
        return await check_opencode_health()
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/opencode/investigate")
async def investigate_with_opencode(req: OpenCodeInvestigationRequest):
    if not req.authorized:
        raise HTTPException(403, "Explicitly authorize the local OpenCode agent to read this project.")
    try:
        safe_project_id = validate_project_id(req.project_id)
        project = get_project(safe_project_id)
        if not project:
            raise HTTPException(404, "Project not found.")
        if req.file_path:
            read_project_file(safe_project_id, req.file_path)
        session = await submit_investigation(
            safe_project_id,
            {
                "title": req.finding_title,
                "rule_id": req.rule_id,
                "severity": req.severity,
                "file_path": req.file_path,
                "line_number": req.line_number,
                "evidence": req.evidence,
                "explanation": req.explanation,
                "recommended_fix": req.recommended_fix,
            },
        )
        return save_opencode_session(session["session_id"], safe_project_id, session["title"])
    except OpenCodeServiceError as exc:
        raise HTTPException(exc.status_code, exc.detail) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/projects/{project_id}/opencode-sessions")
def get_project_opencode_sessions(project_id: str):
    try:
        safe_id = validate_project_id(project_id)
        if not get_project(safe_id):
            raise HTTPException(404, "Project not found.")
        return {"items": list_opencode_sessions(safe_id)}
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/api/opencode/sessions/{session_id}")
async def get_opencode_investigation(session_id: str):
    record = get_opencode_session(session_id)
    if not record:
        raise HTTPException(404, "OpenCode investigation session not found.")
    try:
        return await get_investigation_response(session_id, record["project_id"])
    except OpenCodeServiceError as exc:
        raise HTTPException(exc.status_code, exc.detail) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/opencode/sessions/{session_id}/permissions")
async def get_opencode_investigation_permissions(session_id: str):
    record = get_opencode_session(session_id)
    if not record:
        raise HTTPException(404, "OpenCode investigation session not found.")
    try:
        return {"items": await get_pending_permissions(session_id, record["project_id"])}
    except OpenCodeServiceError as exc:
        raise HTTPException(exc.status_code, exc.detail) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.post("/api/opencode/sessions/{session_id}/permissions/{permission_id}")
async def respond_to_opencode_permission(
    session_id: str,
    permission_id: str,
    req: OpenCodePermissionReply,
):
    record = get_opencode_session(session_id)
    if not record:
        raise HTTPException(404, "OpenCode investigation session not found.")
    try:
        return await respond_to_permission(
            session_id,
            record["project_id"],
            permission_id,
            req.response,
        )
    except OpenCodeServiceError as exc:
        raise HTTPException(exc.status_code, exc.detail) from exc
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/scans")
def get_scan_history(
    limit: int = Query(default=50, ge=1, le=200),
    scan_type: Optional[str] = Query(default=None),
):
    items = list_scans(limit=limit, scan_type=scan_type)
    return {"items": items}


@app.get("/api/scans/{scan_id}")
def get_scan_detail(scan_id: int):
    record = get_scan(scan_id)
    if not record:
        raise HTTPException(404, "Scan not found")
    return record


@app.get("/api/scans/{scan_id}/comparison")
def get_scan_comparison(scan_id: int):
    comparison = compare_website_scan(scan_id)
    if comparison is None:
        raise HTTPException(404, "Scan not found")
    return comparison


@app.delete("/api/scans/{scan_id}")
def remove_scan(scan_id: int):
    if not delete_scan(scan_id):
        raise HTTPException(404, "Scan not found")
    return {"deleted": True, "id": scan_id}


@app.get("/api/findings")
def get_findings(
    scan_id: Optional[int] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
):
    items = list_findings(
        scan_id=scan_id,
        severity=severity,
        status=status,
        source=source,
        search=search,
        limit=limit,
    )
    return {"items": items}


@app.patch("/api/findings/{finding_id}")
def patch_finding_status(finding_id: int, req: FindingStatusUpdate):
    updated = update_finding_status(finding_id, req.status)
    if not updated:
        raise HTTPException(404, "Finding not found")
    return updated


@app.get("/api/ai/models")
async def get_local_models(base_url: Optional[str] = Query(default=None)):
    try:
        info = await check_ollama_health(base_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return info


@app.post("/api/ai/providers/test")
async def test_ai_provider(req: ProviderTestRequest):
    try:
        return await test_local_provider(
            provider_type=req.provider_type,
            base_url=req.base_url,
            model_id=req.model_id,
            api_key=req.api_key,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/ai/chat")
async def ai_chat(req: InferenceChatRequest):
    started = time.perf_counter()
    prompt_size = sum(len(message.content) for message in req.messages)
    try:
        result = await run_inference_chat(
            provider_type=req.provider_type,
            base_url=req.base_url,
            model_id=req.model_id,
            messages=[{"role": m.role, "content": m.content} for m in req.messages],
            api_key=req.api_key,
            temperature=req.temperature,
            max_tokens=req.max_tokens,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except httpx.HTTPError as exc:
        save_inference_event(
            req.provider_type,
            req.model_id,
            "manual_test",
            round((time.perf_counter() - started) * 1000, 1),
            None,
            prompt_size // 4,
            None,
            False,
            type(exc).__name__,
        )
        raise HTTPException(503, f"Local AI provider unavailable: {type(exc).__name__}") from exc
    content = str(result.get("content") or "")
    save_inference_event(
        req.provider_type,
        req.model_id,
        "manual_test",
        result.get("latency_ms"),
        result.get("tokens_per_second"),
        prompt_size // 4,
        len(content) // 4,
        True,
    )
    return result


@app.get("/api/ai/roles")
def get_ai_role_assignments():
    return {"items": list_ai_role_assignments()}


@app.post("/api/ai/roles/{role}")
def set_ai_role_assignment(role: str, req: AiRoleAssignmentRequest):
    if role not in AI_ROLES:
        raise HTTPException(404, "Unknown AI analysis role.")
    try:
        base_url = validate_loopback_url(req.base_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return save_ai_role_assignment(role, req.provider_type, base_url, req.model_id.strip())


@app.delete("/api/ai/roles/{role}")
def remove_ai_role_assignment(role: str):
    if role not in AI_ROLES:
        raise HTTPException(404, "Unknown AI analysis role.")
    if not delete_ai_role_assignment(role):
        raise HTTPException(404, "No model is assigned to this role.")
    return {"deleted": True, "role": role}


@app.post("/api/ai/benchmarks")
async def benchmark_ai_model(req: ModelBenchmarkRequest):
    try:
        base_url = validate_loopback_url(req.base_url)
        return await run_model_benchmark(req.provider_type, base_url, req.model_id.strip())
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(503, f"Local AI provider unavailable during benchmark: {type(exc).__name__}") from exc


@app.get("/api/ai/benchmarks")
def get_ai_benchmark_history(limit: int = Query(default=30, ge=1, le=100)):
    return {"items": list_model_benchmarks(limit)}


@app.get("/api/ai/metrics")
def get_ai_inference_metrics(limit: int = Query(default=100, ge=1, le=500)):
    return get_inference_metrics(limit)


@app.post("/api/ai/explain")
async def explain(req: ExplainRequest):
    record = get_scan(req.scan_id)
    if not record:
        raise HTTPException(404, "Scan not found")
    assignment = list_ai_role_assignments().get("report_writer")
    provider_type = assignment["provider_type"] if assignment else "ollama"
    model = assignment["model_id"] if assignment else req.model
    base_url = assignment["base_url"] if assignment else req.base_url
    started = time.perf_counter()
    prompt_size = len(str(record))
    try:
        res = await explain_scan_with_ollama(
            record,
            model=model,
            base_url=base_url,
            provider_type=provider_type,
            mode=req.mode,
            temperature=req.temperature,
            max_tokens=req.max_tokens,
        )
        update_scan_ai(req.scan_id, res["explanation"], res["model"])
        save_inference_event(
            provider_type,
            res["model"],
            "scan_explanation",
            res.get("latency_ms"),
            res.get("tokens_per_second"),
            prompt_size // 4,
            len(str(res.get("explanation") or "")) // 4,
            True,
        )
        return res
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except httpx.HTTPError as exc:
        save_inference_event(
            provider_type,
            model or "",
            "scan_explanation",
            round((time.perf_counter() - started) * 1000, 1),
            None,
            prompt_size // 4,
            None,
            False,
            type(exc).__name__,
        )
        raise HTTPException(503, "Ollama is unavailable. Start Ollama and pull a local model first.") from exc


@app.post("/api/ai/analyze-finding")
async def analyze_finding(req: AnalyzeFindingRequest):
    assignment = list_ai_role_assignments().get(req.role)
    provider_type = assignment["provider_type"] if assignment else req.provider_type
    base_url = assignment["base_url"] if assignment else req.base_url
    model = assignment["model_id"] if assignment else req.model
    started = time.perf_counter()
    prompt_size = len(str(req.finding)) + len(str(req.evidence or ""))
    try:
        res = await analyze_single_finding_with_ollama(
            req.finding,
            model=model,
            base_url=base_url,
            provider_type=provider_type,
            role=req.role,
            temperature=req.temperature,
            max_tokens=req.max_tokens,
        )
        if req.finding_id:
            update_finding_ai(req.finding_id, res)
        save_inference_event(
            provider_type,
            res.get("analyzed_by_model") or model or "",
            req.role,
            res.get("latency_ms"),
            res.get("tokens_per_second"),
            prompt_size // 4,
            len(str(res.get("raw_response") or "")) // 4,
            True,
        )
        return res
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except httpx.HTTPError as exc:
        save_inference_event(
            provider_type,
            model or "",
            req.role,
            round((time.perf_counter() - started) * 1000, 1),
            None,
            prompt_size // 4,
            None,
            False,
            type(exc).__name__,
        )
        raise HTTPException(503, "The assigned local AI provider is unavailable.") from exc


@app.get("/api/huggingface/models")
async def huggingface_models(
    search: str = Query(default="qwen2.5-coder", max_length=120),
    author: str = Query(default="", max_length=80),
    pipeline_tag: str = Query(default="text-generation", max_length=60),
    sort: str = Query(default="downloads", max_length=40),
    limit: int = Query(default=18, ge=1, le=48),
    gguf: bool = Query(default=True),
):
    try:
        return await fetch_hf_models(
            search=search,
            author=author,
            pipeline_tag=pipeline_tag,
            sort=sort,
            limit=limit,
            gguf_only=gguf,
        )
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"Hugging Face Hub API unreachable: {type(exc).__name__}") from exc


@app.get("/api/huggingface/models/{model_id:path}")
async def huggingface_model_detail(model_id: str):
    try:
        return await fetch_hf_model_detail(model_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"Hugging Face Hub request failed: {type(exc).__name__}") from exc


@app.get("/api/reports/{scan_id}.pdf")
def export_pdf(scan_id: int):
    record = get_scan(scan_id)
    if not record:
        raise HTTPException(404, "Scan not found")
    pdf_bytes = build_pdf_report(record)
    return Response(
        pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=hackend-scan-{scan_id}.pdf"},
    )


@app.get("/api/reports/{scan_id}.json")
def export_json(scan_id: int):
    record = get_scan(scan_id)
    if not record:
        raise HTTPException(404, "Scan not found")
    payload = build_json_report(record)
    return JSONResponse(
        payload,
        headers={"Content-Disposition": f"attachment; filename=hackend-scan-{scan_id}.json"},
    )


@app.get("/api/reports/{scan_id}.md")
def export_markdown(scan_id: int):
    record = get_scan(scan_id)
    if not record:
        raise HTTPException(404, "Scan not found")
    md = build_markdown_report(record)
    return PlainTextResponse(
        md,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=hackend-scan-{scan_id}.md"},
    )
