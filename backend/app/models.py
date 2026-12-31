"""Pydantic models for Hackend unified security API inputs and outputs."""
from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, HttpUrl


SeverityType = Literal["Critical", "High", "Medium", "Low", "Info", "Pass"]
FindingStatusType = Literal["Open", "Reviewing", "Resolved", "False Positive"]
ScanType = Literal["website", "software", "lab"]


class ScanRequest(BaseModel):
    url: HttpUrl
    authorized: bool = Field(
        default=False,
        description="Confirms the caller owns or is authorized to assess this target.",
    )
    include_external_osint: bool = Field(
        default=False,
        description="Optionally query public RDAP WHOIS, crt.sh subdomains, and DNS DoH resolvers.",
    )


class CodeScanRequest(BaseModel):
    target_id: Optional[str] = Field(default=None, max_length=80)
    name: str = Field(..., min_length=1, max_length=120)
    filename: str = Field(..., min_length=1, max_length=240)
    code: str = Field(..., min_length=1, max_length=250_000)
    authorized: bool = Field(
        default=False,
        description="Confirms the caller is authorized to inspect this code snippet.",
    )


class CodeFileItem(BaseModel):
    filename: str = Field(..., min_length=1, max_length=240)
    code: str = Field(..., min_length=1, max_length=250_000)


class CodeFilesScanRequest(BaseModel):
    name: str = Field(default="Uploaded source files", min_length=1, max_length=120)
    files: list[CodeFileItem] = Field(..., min_length=1, max_length=50)
    authorized: bool = Field(default=False)


class ProjectFileItem(BaseModel):
    filename: str = Field(..., min_length=1, max_length=240)
    code: str = Field(..., min_length=1, max_length=1_000_000)


class ProjectCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    files: list[ProjectFileItem] = Field(..., min_length=1, max_length=50)
    authorized: bool = False


class ProjectScanRequest(BaseModel):
    authorized: bool = False


class ProjectPatchRequest(BaseModel):
    file_path: str = Field(..., min_length=1, max_length=240)
    original_content: str = Field(..., max_length=1_000_000)
    proposed_content: str = Field(..., max_length=1_000_000)
    explanation: str = Field(..., min_length=1, max_length=2000)
    finding_id: Optional[int] = Field(default=None, gt=0)


class SoftwareJsonScanRequest(BaseModel):
    filename: str = Field(..., min_length=1, max_length=240)
    content_base64: str = Field(..., min_length=1)
    authorized: bool = Field(default=False)


class CustomThreatCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=140)
    category: str = Field(default="Emerging Threat", min_length=2, max_length=80)
    severity: Literal["Critical", "High", "Medium", "Low", "Info"] = "Medium"
    simple_description: str = Field(..., min_length=10, max_length=2000)
    threat_proof: str = Field(..., min_length=5, max_length=4000)
    fix_summary: str = Field(..., min_length=5, max_length=2000)
    fix_snippet: str = Field(default="", max_length=4000)
    cwe_id: str = Field(default="", max_length=40)
    owasp_category: str = Field(default="", max_length=120)


class ExplainRequest(BaseModel):
    scan_id: int = Field(gt=0)
    model: Optional[str] = Field(default=None, max_length=200)
    base_url: Optional[str] = Field(default=None, max_length=300)
    mode: Literal["simple", "advanced"] = "simple"
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_tokens: int = Field(default=1024, ge=64, le=4096)


class AnalyzeFindingRequest(BaseModel):
    scan_id: Optional[int] = Field(default=None, gt=0)
    finding_id: Optional[int] = Field(default=None, gt=0)
    finding: dict[str, Any]
    evidence: Optional[dict[str, Any]] = None
    model: Optional[str] = Field(default=None, max_length=200)
    base_url: Optional[str] = Field(default=None, max_length=300)
    provider_type: Literal["ollama", "magnitude", "custom"] = "ollama"
    role: Literal["security_analyst", "code_reviewer", "report_writer", "second_opinion"] = "security_analyst"
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_tokens: int = Field(default=768, ge=64, le=4096)


class FindingStatusUpdate(BaseModel):
    status: FindingStatusType


class ProviderTestRequest(BaseModel):
    provider_type: Literal["ollama", "magnitude", "custom"]
    base_url: str = Field(..., min_length=4, max_length=300)
    model_id: Optional[str] = Field(default=None, max_length=200)
    api_key: Optional[str] = Field(default=None, max_length=500)


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str = Field(..., min_length=1, max_length=32000)


class InferenceChatRequest(BaseModel):
    provider_type: Literal["ollama", "magnitude", "custom"] = "ollama"
    base_url: str = Field(default="http://127.0.0.1:11434", min_length=4, max_length=300)
    model_id: str = Field(..., min_length=1, max_length=200)
    messages: list[ChatMessage] = Field(..., min_length=1, max_length=32)
    api_key: Optional[str] = Field(default=None, max_length=500)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_tokens: int = Field(default=512, ge=16, le=4096)


class ModelBenchmarkRequest(BaseModel):
    provider_type: Literal["ollama", "magnitude", "custom"]
    base_url: str = Field(..., min_length=4, max_length=300)
    model_id: str = Field(..., min_length=1, max_length=200)


class AiRoleAssignmentRequest(BaseModel):
    provider_type: Literal["ollama", "magnitude", "custom"]
    base_url: str = Field(..., min_length=4, max_length=300)
    model_id: str = Field(..., min_length=1, max_length=200)


class OpenCodeInvestigationRequest(BaseModel):
    project_id: str = Field(..., min_length=8, max_length=40)
    finding_title: str = Field(..., min_length=1, max_length=300)
    rule_id: str = Field(default="", max_length=100)
    severity: str = Field(default="Info", max_length=30)
    file_path: str = Field(default="", max_length=240)
    line_number: Optional[int] = Field(default=None, ge=1)
    evidence: str = Field(default="", max_length=8000)
    explanation: str = Field(default="", max_length=4000)
    recommended_fix: str = Field(default="", max_length=4000)
    authorized: bool = False


class OpenCodePermissionReply(BaseModel):
    response: Literal["once", "reject"]


class CveQueryRequest(BaseModel):
    query: str = Field(..., min_length=2, max_length=120)
    limit: int = Field(default=8, ge=1, le=20)


class OsvDependencyItem(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    version: Optional[str] = Field(default=None, max_length=60)
    ecosystem: Literal["PyPI", "npm"] = "PyPI"


class OsvCheckRequest(BaseModel):
    packages: list[OsvDependencyItem] = Field(..., min_length=1, max_length=30)


class FindingItem(BaseModel):
    id: int = 0
    scan_id: Optional[int] = None
    rule_id: str = ""
    title: str
    category: str
    severity: str
    source: str = "Scanner"
    asset: str
    detail: str
    fix: str
    evidence: str = ""
    status: str = "Open"
    confidence: str = "High"
    assessment_status: Literal["confirmed_observation", "potential_vulnerability"] = "confirmed_observation"
    line_number: Optional[int] = None
    ai_hypothesis: Optional[dict[str, Any]] = None


class ScanSummary(BaseModel):
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Compute severity counts for a normalized list of findings."""
    return {
        "total": len(findings),
        "critical": sum(1 for item in findings if str(item.get("severity", "")).lower() == "critical"),
        "high": sum(1 for item in findings if str(item.get("severity", "")).lower() == "high"),
        "medium": sum(1 for item in findings if str(item.get("severity", "")).lower() == "medium"),
        "low": sum(1 for item in findings if str(item.get("severity", "")).lower() == "low"),
        "info": sum(1 for item in findings if str(item.get("severity", "")).lower() == "info"),
    }
