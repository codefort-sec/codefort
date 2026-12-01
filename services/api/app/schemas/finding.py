"""Finding schemas matching CodeFort specification with attached structured evidence."""

from datetime import datetime, timezone
from typing import List, Optional
from pydantic import BaseModel, Field
from app.schemas.common import Severity


class FindingEvidence(BaseModel):
    """Concrete, redacted evidence record bound to an individual finding."""

    evidence_id: str = Field(..., description="Deterministic content-addressed evidence ID")
    source_engine: str = Field(..., description="Analyzer engine producing the signal")
    rule_id: str = Field(..., description="Rule identifier")
    rule_version: str = Field("1.0.0", description="Exact rule version used during evaluation")
    category: str = Field("general", description="Threat category identifier")
    cwe: Optional[str] = Field(None, description="CWE weakness classification")
    file_path: Optional[str] = Field(None, description="Inspected artifact file path")
    line_start: Optional[int] = Field(None, description="Starting line number")
    line_end: Optional[int] = Field(None, description="Ending line number")
    matched_snippet: Optional[str] = Field(None, description="Redacted matched source snippet")
    artifact_sha256: Optional[str] = Field(None, description="SHA-256 digest of inspected file")
    rationale: Optional[str] = Field(None, description="Deterministic explanation of match")


class FindingBase(BaseModel):
    rule_id: str = Field(..., description="Unique analyzer rule identifier")
    rule_version: Optional[str] = Field("1.0.0", description="Rule version for auditability")
    category: Optional[str] = Field(None, description="Threat category")
    cwe: Optional[str] = Field(None, description="CWE identifier")
    title: str = Field(..., description="Short finding title")
    description: Optional[str] = Field(None, description="Detailed finding explanation")
    severity: Severity = Field(..., description="Finding severity")
    file_path: Optional[str] = Field(None, description="Affected file path")
    line_start: Optional[int] = Field(None, description="Starting line number")
    line_end: Optional[int] = Field(None, description="Ending line number")
    evidence_id: Optional[str] = Field(None, description="Linked evidence ID")
    evidence: Optional[FindingEvidence] = Field(None, description="Structured evidence payload")
    recommendation: Optional[str] = Field(None, description="Recommended remediation action")
    confidence: Optional[float] = Field(None, ge=0.0, le=1.0, description="Confidence score")
    suppressed_by_exception: bool = Field(False, description="True if waived by an active policy exception")
    exception_id: Optional[str] = Field(None, description="Exception/waiver ID if suppressed")


class FindingResponse(FindingBase):
    id: str = Field(..., description="Unique finding UUID")
    scan_id: str = Field(..., description="Associated scan ID")
    fingerprint: str = Field(..., description="Unique hash for deduplication")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timestamp of finding creation",
    )


class FindingListResponse(BaseModel):
    findings: List[FindingResponse]
    total: int
    limit: int
    cursor: Optional[str] = None
