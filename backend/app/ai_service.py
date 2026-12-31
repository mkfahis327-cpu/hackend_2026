"""Local AI (Ollama / Magnitude / OpenAI-compatible loopback) and Hugging Face Hub discovery via HTTPX."""
from __future__ import annotations

import ctypes
import ipaddress
import json
import math
import os
import platform
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import quote, urlparse

import httpx


HF_BASE_URL = "https://huggingface.co"
HF_MODEL_ID_PATTERN = re.compile(r"^[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)?$")
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low", "Info"}
VALID_CONFIDENCE = {"High", "Medium", "Low"}


def default_ollama_url() -> str:
    return (os.getenv("OLLAMA_URL") or os.getenv("OLLAMA_BASE_URL") or "http://127.0.0.1:11434").strip().rstrip("/")


def default_ollama_model() -> str:
    return os.getenv("OLLAMA_MODEL", "qwen2.5-coder:3b").strip()


def validate_loopback_url(raw_url: str, allow_lan: bool = False) -> str:
    """Validate that local AI provider URLs resolve strictly to loopback addresses."""
    cleaned = raw_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Endpoint URL must start with http:// or https://")

    host = parsed.hostname.lower()
    if host in {"localhost", "host.docker.internal"}:
        return cleaned

    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("Only loopback hosts (127.0.0.1, ::1, localhost) are permitted for local AI endpoints.") from exc

    if ip.is_loopback:
        return cleaned
    if allow_lan and ip.is_private and not ip.is_link_local:
        return cleaned
    raise ValueError("Non-loopback AI endpoints are rejected by local safety policy.")


async def check_ollama_health(base_url: Optional[str] = None) -> dict[str, Any]:
    """Probe Ollama /api/tags via HTTPX and return available models."""
    resolved_url = validate_loopback_url(base_url or default_ollama_url())
    preferred = default_ollama_model()
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=2.5) as client:
            resp = await client.get(f"{resolved_url}/api/tags")
            resp.raise_for_status()
            payload = resp.json()
        latency_ms = round((time.perf_counter() - started) * 1000, 1)
        raw_models = payload.get("models", []) if isinstance(payload, dict) else []
        models: list[dict[str, Any]] = []
        for item in raw_models:
            details = item.get("details") or {}
            name = item.get("name") or item.get("model")
            if not name:
                continue
            models.append(
                {
                    "id": name,
                    "name": name,
                    "family": details.get("family"),
                    "parameter_size": details.get("parameter_size"),
                    "quantization_level": details.get("quantization_level"),
                    "format": details.get("format"),
                    "size_bytes": item.get("size"),
                    "modified_at": item.get("modified_at"),
                }
            )
        names = [m["name"] for m in models]
        active_model = preferred if preferred in names else (names[0] if names else preferred)
        return {
            "available": True,
            "base_url": resolved_url,
            "model": active_model,
            "models": models,
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        return {
            "available": False,
            "base_url": resolved_url,
            "model": "Ollama offline",
            "models": [],
            "latency_ms": None,
            "error": type(exc).__name__,
        }


async def test_local_provider(
    provider_type: str,
    base_url: str,
    model_id: Optional[str] = None,
    api_key: Optional[str] = None,
) -> dict[str, Any]:
    """Probe Ollama, Magnitude, or a custom OpenAI-compatible loopback provider."""
    safe_base = validate_loopback_url(base_url)
    started = time.perf_counter()

    if provider_type == "ollama":
        info = await check_ollama_health(safe_base)
        return {
            "provider": "ollama",
            "display_name": "Ollama (Local Engine)",
            "base_url": safe_base,
            "connected": info["available"],
            "latency_ms": info.get("latency_ms"),
            "models": info.get("models", []),
            "error": info.get("error"),
        }

    headers: dict[str, str] = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            if provider_type == "magnitude":
                health_resp = await client.get(f"{safe_base}/health")
                models_resp = await client.get(f"{safe_base}/inference/v1/models")
                latency_ms = round((time.perf_counter() - started) * 1000, 1)
                raw = models_resp.json() if models_resp.is_success else {}
                items = raw.get("data") or raw.get("models") or []
                models = [
                    {
                        "id": m.get("id") or m.get("model"),
                        "name": m.get("name") or m.get("id") or m.get("model"),
                        "owned_by": m.get("owned_by"),
                    }
                    for m in items
                    if isinstance(m, dict) and (m.get("id") or m.get("model"))
                ]
                return {
                    "provider": "magnitude",
                    "display_name": "Magnitude",
                    "base_url": safe_base,
                    "connected": health_resp.is_success or bool(models),
                    "latency_ms": latency_ms,
                    "models": models,
                    "error": None if (health_resp.is_success or models) else f"HTTP {health_resp.status_code}",
                }

            resp = await client.get(f"{safe_base}/v1/models", headers=headers)
            if resp.status_code == 404:
                resp = await client.get(f"{safe_base}/models", headers=headers)
            latency_ms = round((time.perf_counter() - started) * 1000, 1)
            resp.raise_for_status()
            raw = resp.json()
            items = raw.get("data", []) if isinstance(raw, dict) else []
            models = [
                {"id": m.get("id"), "name": m.get("id"), "owned_by": m.get("owned_by")}
                for m in items
                if isinstance(m, dict) and m.get("id")
            ]
            if not models and model_id:
                models = [{"id": model_id, "name": model_id}]
            return {
                "provider": "custom",
                "display_name": "Custom Local OpenAI-Compatible",
                "base_url": safe_base,
                "connected": True,
                "latency_ms": latency_ms,
                "models": models,
                "error": None,
            }
    except Exception as exc:
        return {
            "provider": provider_type,
            "display_name": provider_type.title(),
            "base_url": safe_base,
            "connected": False,
            "latency_ms": None,
            "models": [],
            "error": str(exc),
        }


async def run_inference_chat(
    provider_type: str,
    base_url: str,
    model_id: str,
    messages: list[dict[str, str]],
    api_key: Optional[str] = None,
    temperature: float = 0.2,
    max_tokens: int = 512,
) -> dict[str, Any]:
    """Execute chat inference against a validated loopback local AI provider."""
    safe_base = validate_loopback_url(base_url)
    started = time.perf_counter()
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    async with httpx.AsyncClient(timeout=120.0) as client:
        if provider_type == "ollama":
            resp = await client.post(
                f"{safe_base}/api/chat",
                json={
                    "model": model_id,
                    "messages": messages,
                    "stream": False,
                    "options": {"temperature": temperature, "num_predict": max_tokens},
                },
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
            latency_ms = round((time.perf_counter() - started) * 1000, 1)
            eval_count = data.get("eval_count")
            eval_ns = data.get("eval_duration")
            tok_s = (
                round(eval_count / (eval_ns / 1e9), 1)
                if isinstance(eval_count, (int, float)) and isinstance(eval_ns, (int, float)) and eval_ns > 0
                else None
            )
            return {
                "ok": True,
                "provider": "ollama",
                "model": model_id,
                "content": (data.get("message") or {}).get("content", ""),
                "latency_ms": latency_ms,
                "tokens_per_second": tok_s,
            }

        endpoint = (
            f"{safe_base}/inference/v1/chat/completions"
            if provider_type == "magnitude"
            else f"{safe_base}/v1/chat/completions"
        )
        resp = await client.post(
            endpoint,
            json={
                "model": model_id,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
            },
            headers=headers,
        )
        resp.raise_for_status()
        data = resp.json()
        latency_ms = round((time.perf_counter() - started) * 1000, 1)
        choices = data.get("choices") or []
        content = ((choices[0] or {}).get("message") or {}).get("content", "") if choices else ""
        usage = data.get("usage") or {}
        comp_tokens = usage.get("completion_tokens")
        tok_s = round(comp_tokens / (latency_ms / 1000.0), 1) if isinstance(comp_tokens, (int, float)) and latency_ms > 0 else None
        return {
            "ok": True,
            "provider": provider_type,
            "model": model_id,
            "content": content,
            "latency_ms": latency_ms,
            "tokens_per_second": tok_s,
        }


async def explain_scan_with_ollama(
    scan_record: dict[str, Any],
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    provider_type: str = "ollama",
    mode: str = "simple",
    temperature: float = 0.2,
    max_tokens: int = 1024,
) -> dict[str, Any]:
    """Generate a grounded, defensive Markdown explanation for a persisted scan."""
    resolved_url = validate_loopback_url(base_url or default_ollama_url())
    resolved_model = (model or default_ollama_model()).strip()

    # Check if requested model exists or auto-fallback when unspecified
    if not model and provider_type == "ollama":
        health = await check_ollama_health(resolved_url)
        if health.get("available") and health.get("model"):
            resolved_model = health["model"]

    audience_instruction = (
        "Write in clear, simple English for a website owner or beginner. Avoid unexplained jargon, "
        "explain what each issue means in everyday terms, and list the top 3 concrete fixes first."
        if mode == "simple"
        else "Write for a security engineer with technical depth: reference exact headers, protocols, CWE classes, and implementation-ready remediation."
    )

    prompt = (
        f"Act as a cautious defensive application-security analyst. {audience_instruction} "
        "Explain ONLY the supplied scanner observations and findings. Do not invent vulnerabilities or claim "
        "exploitability without evidence. Distinguish observed configuration issues from inferred risk. Return concise Markdown with:\n"
        "1. Executive Summary\n"
        "2. Prioritized Findings & Concrete Fixes\n"
        "3. Confidence & Limitations\n"
        "Do not provide offensive exploit payloads.\n\n"
        f"TARGET: {scan_record.get('target')} (type: {scan_record.get('scan_type', 'website')})\n"
        f"SUMMARY: {json.dumps(scan_record.get('summary', {}))}\n"
        f"FINDINGS: {json.dumps(scan_record.get('findings', []))[:14000]}"
    )
    res = await run_inference_chat(
        provider_type=provider_type,
        base_url=resolved_url,
        model_id=resolved_model,
        messages=[
            {"role": "system", "content": "You are a concise defensive cybersecurity analyst."},
            {"role": "user", "content": prompt},
        ],
        temperature=temperature,
        max_tokens=max_tokens,
    )
    return {
        "model": resolved_model,
        "explanation": res["content"],
        "latency_ms": res["latency_ms"],
        "tokens_per_second": res["tokens_per_second"],
    }


def parse_structured_ai_analysis(raw_text: str, model_id: str) -> dict[str, Any]:
    """Parse JSON structured output from a local AI model, falling back transparently if invalid JSON."""
    cleaned = raw_text.strip()
    match = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned, re.I)
    candidate = match.group(1).strip() if match else cleaned

    start = candidate.find("{")
    end = candidate.rfind("}")
    if start >= 0 and end > start:
        try:
            parsed = json.loads(candidate[start : end + 1])
            if isinstance(parsed, dict) and str(parsed.get("summary", "")).strip():
                sev_raw = str(parsed.get("severity") or parsed.get("severityAssessment") or "Medium").title()
                conf_raw = str(parsed.get("confidence") or "Medium").title()
                steps_raw = parsed.get("remediation_steps") or parsed.get("remediationSteps") or []
                steps = [str(s) for s in steps_raw if str(s).strip()][:8] if isinstance(steps_raw, list) else []
                return {
                    "summary": str(parsed["summary"]).strip(),
                    "what_detected": str(
                        parsed.get("what_detected") or parsed.get("whatDetected") or parsed["summary"]
                    ).strip(),
                    "why_it_matters": str(
                        parsed.get("why_it_matters")
                        or parsed.get("whyItMatters")
                        or parsed.get("risk_hypothesis")
                        or "Review the evidence and deployment context."
                    ).strip(),
                    "severity": sev_raw if sev_raw in VALID_SEVERITIES else "Medium",
                    "risk_hypothesis": str(
                        parsed.get("risk_hypothesis") or parsed.get("riskHypothesis") or "Review evidence manually."
                    ).strip(),
                    "exploitation_path": str(
                        parsed.get("exploitation_path")
                        or parsed.get("exploitationPath")
                        or "Requires manual verification."
                    ).strip(),
                    "remediation_steps": steps or ["Validate input and enforce defensive defaults."],
                    "confidence": conf_raw if conf_raw in VALID_CONFIDENCE else "Medium",
                    "validated_json": True,
                    "analyzed_by_model": model_id,
                    "analyzed_at": datetime.now(timezone.utc).isoformat(),
                    "raw_response": cleaned,
                }
        except Exception:
            pass

    return {
        "summary": cleaned[:400] or "Model returned an empty response.",
        "what_detected": "The finding requires manual review against the captured scanner evidence.",
        "why_it_matters": "Model output was not valid structured JSON; impact is unverified.",
        "severity": "Medium",
        "risk_hypothesis": "Model output was not valid structured JSON; treat as an unvalidated hypothesis.",
        "exploitation_path": "Manual verification required.",
        "remediation_steps": ["Inspect the raw response and verify against scanner evidence."],
        "confidence": "Low",
        "validated_json": False,
        "analyzed_by_model": model_id,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "raw_response": cleaned,
    }


async def analyze_single_finding_with_ollama(
    finding: dict[str, Any],
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    provider_type: str = "ollama",
    role: str = "security_analyst",
    temperature: float = 0.2,
    max_tokens: int = 768,
) -> dict[str, Any]:
    """Generate a structured JSON hypothesis for a single finding (used by Security Lab & Second Opinion)."""
    resolved_url = validate_loopback_url(base_url or default_ollama_url())
    resolved_model = (model or default_ollama_model()).strip()
    if not model and provider_type == "ollama":
        health = await check_ollama_health(resolved_url)
        if health.get("available") and health.get("model"):
            resolved_model = health["model"]

    role_notes = {
        "security_analyst": "Analyze this scanner finding and explain its risk, evidence, and remediation.",
        "code_reviewer": "Review the supplied code evidence for correctness and explain any context that could change the finding.",
        "report_writer": "Write a concise, evidence-grounded remediation summary suitable for a security report.",
        "second_opinion": "Provide an independent second-opinion review of this security observation.",
    }
    role_note = role_notes.get(role, role_notes["security_analyst"])
    prompt = (
        f"{role_note} Reply ONLY with JSON matching:\n"
        '{"what_detected":"...","why_it_matters":"...","summary":"...","severity":"Critical|High|Medium|Low|Info","risk_hypothesis":"...","remediation_steps":["..."],"confidence":"High|Medium|Low"}\n'
        "Use only the supplied evidence; distinguish observed facts from possible impact. Do not present a potential vulnerability as confirmed exploitability. Do not invent configuration details.\n\n"
        f"Rule: {finding.get('rule_id', '')} - {finding.get('title', '')}\n"
        f"Classification: {finding.get('assessment_status', 'unclassified observation')}\n"
        f"Asset/Line: {finding.get('asset', '')}:{finding.get('line_number', '')}\n"
        f"Detail: {finding.get('detail', '')}\n"
        f"Evidence: {finding.get('evidence', '')}"
    )
    res = await run_inference_chat(
        provider_type=provider_type,
        base_url=resolved_url,
        model_id=resolved_model,
        messages=[
            {"role": "system", "content": "You are a concise defensive cybersecurity analyst. Respond with JSON only."},
            {"role": "user", "content": prompt},
        ],
        temperature=temperature,
        max_tokens=max_tokens,
    )
    parsed = parse_structured_ai_analysis(res["content"], resolved_model)
    parsed["latency_ms"] = res["latency_ms"]
    parsed["tokens_per_second"] = res["tokens_per_second"]
    parsed["role"] = role
    return parsed


def _parse_param_count(tags: list[str], model_id: str, safetensors_total: Optional[int]) -> Optional[str]:
    if isinstance(safetensors_total, int) and safetensors_total > 0:
        if safetensors_total >= 1_000_000_000:
            val = safetensors_total / 1e9
            return f"{val:.0f}B" if safetensors_total >= 1e10 else f"{val:.1f}B"
        if safetensors_total >= 1_000_000:
            return f"{round(safetensors_total / 1e6)}M"
    combined = f"{model_id} {' '.join(tags)}"
    m = re.search(r"\b(\d{1,3}(?:\.\d{1,2})?)[bB](?:[-_\s.]|$)", combined)
    return f"{m.group(1)}B" if m else None


def _estimate_hardware(param_count: Optional[str], is_gguf: bool) -> dict[str, Any]:
    if not param_count:
        return {"min_ram_gb": None, "recommended_ram_gb": None, "note": "Insufficient parameter metadata."}
    m = re.match(r"(\d+(?:\.\d+)?)\s*([BM])", param_count, re.I)
    if not m:
        return {"min_ram_gb": None, "recommended_ram_gb": None, "note": "Unrecognized parameter size format."}
    num = float(m.group(1))
    billions = num if m.group(2).upper() == "B" else num / 1000.0
    min_gb = max(2, math.ceil(billions * (0.65 if is_gguf else 1.1) + (1.5 if is_gguf else 2.0)))
    rec_gb = max(4, math.ceil(billions * (0.95 if is_gguf else 2.1) + (3.0 if is_gguf else 4.0)))
    return {
        "min_ram_gb": min_gb,
        "recommended_ram_gb": rec_gb,
        "note": "Estimated for Q4_K_M GGUF quantization." if is_gguf else "Estimated for FP16 weights.",
    }


def get_system_hardware() -> dict[str, Any]:
    """Detect real host OS, CPU, RAM, disk, and optional NVIDIA GPU VRAM without external packages."""
    ram_total_gb: Optional[float] = None
    ram_avail_gb: Optional[float] = None

    system_name = platform.system()
    try:
        if system_name == "Windows":
            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                ram_total_gb = round(stat.ullTotalPhys / (1024 ** 3), 2)
                ram_avail_gb = round(stat.ullAvailPhys / (1024 ** 3), 2)
        elif os.path.exists("/proc/meminfo"):
            meminfo: dict[str, int] = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.split(":")
                    if len(parts) == 2:
                        num_match = re.search(r"(\d+)", parts[1])
                        if num_match:
                            meminfo[parts[0].strip()] = int(num_match.group(1))
            if "MemTotal" in meminfo:
                ram_total_gb = round(meminfo["MemTotal"] / (1024 ** 2), 2)
            if "MemAvailable" in meminfo:
                ram_avail_gb = round(meminfo["MemAvailable"] / (1024 ** 2), 2)
    except Exception:
        pass

    disk_free_gb: Optional[float] = None
    try:
        disk_free_gb = round(shutil.disk_usage(os.getcwd()).free / (1024 ** 3), 2)
    except Exception:
        pass

    gpu_name: Optional[str] = None
    gpu_vram_gb: Optional[float] = None
    try:
        proc = subprocess.run(
            ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            first = proc.stdout.strip().splitlines()[0]
            parts = [p.strip() for p in first.split(",")]
            if len(parts) >= 2:
                gpu_name = parts[0]
                gpu_vram_gb = round(float(parts[1]) / 1024.0, 2)
    except Exception:
        pass

    return {
        "os": f"{system_name} {platform.release()}".strip(),
        "arch": platform.machine(),
        "cpu_cores": os.cpu_count() or 1,
        "ram_total_gb": ram_total_gb,
        "ram_available_gb": ram_avail_gb,
        "disk_free_gb": disk_free_gb,
        "gpu_name": gpu_name,
        "gpu_vram_gb": gpu_vram_gb,
    }


def evaluate_model_compatibility(
    hardware: dict[str, Any],
    param_count: Optional[str],
    is_gguf: bool,
) -> dict[str, Any]:
    """Assess whether the current machine can realistically run a given Hugging Face model."""
    est = _estimate_hardware(param_count, is_gguf)
    min_gb = est.get("min_ram_gb")
    rec_gb = est.get("recommended_ram_gb")
    total_ram = hardware.get("ram_total_gb")
    avail_ram = hardware.get("ram_available_gb")
    vram = hardware.get("gpu_vram_gb")

    if min_gb is None:
        return {
            "status": "Unknown Size",
            "supported": None,
            "estimated_min_ram_gb": None,
            "estimated_rec_ram_gb": None,
            "accel": "Unknown",
            "reason": "Model parameter count is missing; inspect repository file sizes before running.",
        }

    if total_ram is None:
        return {
            "status": "Unknown Host RAM",
            "supported": None,
            "estimated_min_ram_gb": min_gb,
            "estimated_rec_ram_gb": rec_gb,
            "accel": "CPU / GPU",
            "reason": f"Needs ~{min_gb} GB RAM ({rec_gb} GB recommended); host RAM unavailable.",
        }

    if vram is not None and vram >= min_gb:
        accel = f"GPU ({hardware.get('gpu_name')}, {vram} GB VRAM)"
    else:
        accel = "CPU + System RAM"

    if min_gb > total_ram:
        return {
            "status": "Not Supported",
            "supported": False,
            "estimated_min_ram_gb": min_gb,
            "estimated_rec_ram_gb": rec_gb,
            "accel": accel,
            "reason": f"Needs ~{min_gb} GB RAM, exceeding your {total_ram} GB system RAM. Choose a smaller or GGUF model.",
        }

    if (avail_ram is not None and min_gb > avail_ram) or (rec_gb is not None and rec_gb > total_ram):
        return {
            "status": "Tight Fit",
            "supported": True,
            "estimated_min_ram_gb": min_gb,
            "estimated_rec_ram_gb": rec_gb,
            "accel": accel,
            "reason": (
                f"Fits {total_ram} GB total RAM (~{min_gb} GB min), but free RAM is {avail_ram} GB "
                f"(recommended {rec_gb} GB). Close heavy apps or use Q4 GGUF."
            ),
        }

    return {
        "status": "Supported",
        "supported": True,
        "estimated_min_ram_gb": min_gb,
        "estimated_rec_ram_gb": rec_gb,
        "accel": accel,
        "reason": f"Supported on your system ({total_ram} GB RAM / {avail_ram} GB free). Est. {min_gb}–{rec_gb} GB needed.",
    }


def evaluate_model_safety(
    model_id: str,
    siblings: list[dict[str, Any]],
    formats: set[str],
    license_val: Optional[str],
    is_gated: bool,
    downloads: int,
) -> dict[str, Any]:
    """Perform static repository safety checks on a Hugging Face model before download."""
    filenames = [str(s.get("rfilename") or s.get("filename") or "") for s in siblings if isinstance(s, dict)]
    lower_names = [f.lower() for f in filenames]

    pickle_files = [f for f in filenames if f.lower().endswith((".bin", ".pt", ".pth", ".ckpt", ".pkl"))]
    python_files = [f for f in filenames if f.lower().endswith(".py")]
    safe_files = [f for f in filenames if f.lower().endswith((".gguf", ".safetensors", ".onnx"))]

    warnings: list[str] = []
    checks: list[dict[str, Any]] = []

    if pickle_files and not safe_files:
        warnings.append(
            f"Contains pickle-based weight file(s) ({pickle_files[0]}) with no GGUF/Safetensors alternative. "
            "Pickle weights can execute arbitrary Python code on load."
        )
        checks.append({"label": "Weight format", "ok": False, "detail": "Pickle (.bin/.pt/.ckpt) deserialization risk"})
    elif pickle_files and safe_files:
        warnings.append(
            f"Includes legacy pickle weights alongside safer formats ({', '.join(sorted(formats))}). Download only .gguf or .safetensors."
        )
        checks.append({"label": "Weight format", "ok": True, "detail": "Safe GGUF/Safetensors available (skip .bin/.pt)"})
    elif safe_files or "GGUF" in formats or "safetensors" in formats:
        checks.append({"label": "Weight format", "ok": True, "detail": "Data-only format (GGUF / Safetensors)"})
    else:
        checks.append({"label": "Weight format", "ok": None, "detail": "Format list incomplete; verify files on HF Hub"})

    if python_files:
        warnings.append(
            f"Contains {len(python_files)} custom Python file(s) (e.g. {python_files[0]}). "
            "Do not enable trust_remote_code=True without reading the code."
        )
        checks.append({"label": "Remote code check", "ok": False, "detail": f"{len(python_files)} custom .py file(s) present"})
    else:
        checks.append({"label": "Remote code check", "ok": True, "detail": "No custom modeling .py files detected"})

    if license_val:
        checks.append({"label": "License check", "ok": True, "detail": f"Declared license: {license_val}"})
    else:
        warnings.append("No explicit license metadata declared; review model card terms before commercial use.")
        checks.append({"label": "License check", "ok": False, "detail": "License unspecified"})

    if is_gated:
        warnings.append("Gated repository: requires accepting author terms and authenticating with a Hugging Face token.")

    if downloads < 100:
        warnings.append("Low download count (< 100); verify author provenance and SHA checksums carefully.")

    if pickle_files and not safe_files:
        verdict = "Caution: Pickle Code-Execution Risk"
        risk_level = "High"
    elif python_files or not license_val:
        verdict = "Review Recommended"
        risk_level = "Medium"
    else:
        verdict = "Safe Weight Format"
        risk_level = "Low"

    return {
        "verdict": verdict,
        "risk_level": risk_level,
        "safe_to_pull_gguf": bool("GGUF" in formats or "safetensors" in formats) and not (pickle_files and not safe_files),
        "has_pickle_weights": bool(pickle_files),
        "has_custom_python": bool(python_files),
        "custom_python_files": python_files[:6],
        "pickle_files": pickle_files[:6],
        "warnings": warnings,
        "checks": checks,
    }


def _normalize_hf_model(raw: dict[str, Any], hardware: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    mid = str(raw.get("id") or raw.get("modelId") or "")
    parts = mid.split("/")
    author = str(raw.get("author") or (parts[0] if len(parts) > 1 else "community"))
    name = "/".join(parts[1:]) if len(parts) > 1 else mid
    tags = [str(t) for t in (raw.get("tags") or [])]
    siblings = raw.get("siblings") or []
    card_data = raw.get("cardData") if isinstance(raw.get("cardData"), dict) else {}
    safetensors = raw.get("safetensors") if isinstance(raw.get("safetensors"), dict) else {}

    formats: set[str] = set()
    gguf_files: list[str] = []
    for s in siblings:
        if not isinstance(s, dict):
            continue
        fn = str(s.get("rfilename") or "")
        low = fn.lower()
        if low.endswith(".gguf"):
            formats.add("GGUF")
            if len(gguf_files) < 12:
                gguf_files.append(fn)
        elif low.endswith(".safetensors"):
            formats.add("safetensors")
        elif low.endswith(".onnx"):
            formats.add("ONNX")
    lower_tags = {t.lower() for t in tags}
    if "gguf" in lower_tags or "gguf" in mid.lower():
        formats.add("GGUF")
    if "safetensors" in lower_tags:
        formats.add("safetensors")
    if "mlx" in lower_tags or "mlx" in mid.lower():
        formats.add("MLX")

    is_gguf = "GGUF" in formats
    runtimes: list[str] = []
    if is_gguf:
        runtimes.extend(["Ollama", "llama.cpp", "LM Studio"])
    if "safetensors" in formats:
        runtimes.append("Transformers / vLLM")
    if "MLX" in formats:
        runtimes.append("MLX (Apple Silicon)")

    license_val = card_data.get("license")
    if not isinstance(license_val, str) or not license_val.strip():
        lic_tag = next((t for t in tags if t.startswith("license:")), None)
        license_val = lic_tag.split("license:", 1)[1] if lic_tag else None

    param_count = _parse_param_count(tags, mid, safetensors.get("total"))
    lower_all = f"{mid} {' '.join(tags)}".lower()
    is_gated = raw.get("gated") in (True, "auto", "manual")
    downloads = int(raw.get("downloads") or 0)
    hw = hardware or get_system_hardware()

    return {
        "id": mid,
        "name": name,
        "author": author,
        "pipeline_tag": raw.get("pipeline_tag"),
        "library_name": raw.get("library_name"),
        "parameter_count": param_count,
        "downloads": downloads,
        "likes": raw.get("likes", 0),
        "last_modified": raw.get("lastModified"),
        "license": license_val,
        "gated": is_gated,
        "formats": sorted(formats),
        "is_gguf": is_gguf,
        "sample_gguf_files": gguf_files[:8],
        "compatible_runtimes": runtimes,
        "is_code_focused": any(k in lower_all for k in ("coder", "code", "starcoder", "codellama", "qwen2.5-coder")),
        "is_security_focused": any(k in lower_all for k in ("security", "cyber", "vuln", "pentest", "infosec")),
        "hardware_estimate": _estimate_hardware(param_count, is_gguf),
        "system_compatibility": evaluate_model_compatibility(hw, param_count, is_gguf),
        "safety_audit": evaluate_model_safety(mid, siblings, formats, license_val, is_gated, downloads),
        "ollama_command": f"ollama run hf.co/{mid}" if is_gguf else f"# Choose a GGUF variant first:\nollama run hf.co/{mid}",
        "url": f"{HF_BASE_URL}/{'/'.join(quote(p, safe='') for p in mid.split('/'))}",
    }


def _hf_headers() -> dict[str, str]:
    headers = {"Accept": "application/json", "User-Agent": "Hackend-Security-Dashboard/1.0"}
    token = os.getenv("HF_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def fetch_hf_models(
    search: str = "",
    author: str = "",
    pipeline_tag: str = "text-generation",
    sort: str = "downloads",
    limit: int = 18,
    gguf_only: bool = True,
) -> dict[str, Any]:
    """Query Hugging Face Hub API safely via HTTPX (metadata discovery only)."""
    allowed_sorts = {"downloads", "likes", "lastModified", "trendingScore"}
    params: list[tuple[str, str]] = [
        ("sort", sort if sort in allowed_sorts else "downloads"),
        ("direction", "-1"),
        ("limit", str(max(1, min(limit, 48)))),
        ("full", "true"),
    ]
    if search.strip():
        params.append(("search", search.strip()[:120]))
    if author.strip():
        params.append(("author", author.strip()[:80]))
    if pipeline_tag.strip() and pipeline_tag != "all":
        params.append(("pipeline_tag", pipeline_tag.strip()[:60]))
    if gguf_only:
        params.append(("filter", "gguf"))

    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(f"{HF_BASE_URL}/api/models", params=params, headers=_hf_headers())
        resp.raise_for_status()
        raw_items = resp.json()

    hw = get_system_hardware()
    models = [_normalize_hf_model(item, hardware=hw) for item in raw_items if isinstance(item, dict)]
    return {"connected": True, "count": len(models), "system": hw, "models": models}


async def fetch_hf_model_detail(model_id: str) -> dict[str, Any]:
    """Inspect metadata of a single Hugging Face repository via HTTPX."""
    cleaned = model_id.strip()
    if not cleaned or len(cleaned) > 160 or not HF_MODEL_ID_PATTERN.match(cleaned):
        raise ValueError("Invalid Hugging Face model ID format.")
    safe_path = "/".join(quote(part, safe="") for part in cleaned.split("/"))
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(f"{HF_BASE_URL}/api/models/{safe_path}", headers=_hf_headers())
        resp.raise_for_status()
        raw = resp.json()
    hw = get_system_hardware()
    norm = _normalize_hf_model(raw, hardware=hw)
    siblings = [
        {"filename": s.get("rfilename"), "size": s.get("size")}
        for s in (raw.get("siblings") or [])
        if isinstance(s, dict) and s.get("rfilename")
    ]
    return {"connected": True, "system": hw, "model": {**norm, "file_count": len(siblings), "top_files": siblings[:16]}}
