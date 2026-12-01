"""Policy, Explainable Risk Scoring, Waiver Exception, and Feedback Schemas."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field
from app.schemas.common import Verdict


class PolicyConfig(BaseModel):
    """Unified security enforcement configuration (org-level + repo-level overrides)."""

    block_threshold: int = Field(70, ge=0, le=100, description="Minimum risk score triggering BLOCKED verdict")
    review_threshold: int = Field(25, ge=0, le=100, description="Minimum risk score triggering REVIEW_REQUIRED verdict")
    block_on_critical: bool = Field(True, description="Automatically block on any active CRITICAL finding")
    review_on_high: bool = Field(True, description="Require human review on HIGH severity findings")
    require_static: bool = Field(True, description="Fail closed to SCAN_ERROR if static analyzer fails")
    require_dependency: bool = Field(True, description="Fail closed to SCAN_ERROR if dependency intel fails")
    require_workflow: bool = Field(True, description="Fail closed to SCAN_ERROR if workflow linter fails")
    fail_closed_on_missing_diff: bool = Field(
        True, description="Never emit PASS when PR diff/files cannot be retrieved from GitHub"
    )
    locked_fields: List[str] = Field(
        default_factory=list,
        description="Org-mandated policy fields that repository settings are not permitted to weaken",
    )


class OrganizationPolicyUpdate(BaseModel):
    policy: Dict[str, Any] = Field(..., description="Organization-wide default/locked security policy")


class PolicyExceptionCreate(BaseModel):
    scope_type: Literal["organization", "repository"] = Field("repository")
    scope_target: str = Field(..., description="Organization login or 'owner/repo'")
    rule_id: Optional[str] = Field(None, description="Rule ID or wildcard pattern (e.g., gha.pinning.*)")
    fingerprint: Optional[str] = Field(None, description="Exact finding fingerprint to waive")
    file_path: Optional[str] = Field(None, description="Optional file path constraint")
    reason: str = Field(..., min_length=5, description="Security justification for waiver")
    created_by: str = Field("security-admin", description="Actor creating exception")
    expires_at: Optional[datetime] = Field(None, description="Optional UTC expiry timestamp")


class PolicyExceptionRecord(PolicyExceptionCreate):
    id: str
    active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ScoreContribution(BaseModel):
    finding_id: str
    rule_id: str
    rule_version: str = "1.0.0"
    category: str = "general"
    severity: str
    base_weight: int
    confidence: float
    contribution: int
    suppressed: bool = False
    exception_id: Optional[str] = None
    reason: str


class ScoreBreakdown(BaseModel):
    scoring_version: str = "2.0.0"
    ruleset_version: str = "2026.12.0"
    raw_points: int
    final_score: int = Field(..., ge=0, le=100)
    risk_level: str
    verdict: Verdict
    applied_thresholds: Dict[str, Any]
    decision_rationale: str
    contributions: List[ScoreContribution] = Field(default_factory=list)
    suppressed_count: int = 0
    exceptions_applied: List[str] = Field(default_factory=list)


class FindingFeedbackCreate(BaseModel):
    label: Literal["FALSE_POSITIVE", "TRUE_POSITIVE", "BENIGN_CONTEXT"] = Field(
        ..., description="Analyst verdict feedback label"
    )
    comment: Optional[str] = Field(None, description="Optional context or explanation")
    submitted_by: str = Field("reviewer", description="Reviewer login")
    scan_id: Optional[str] = Field(None, description="Optional scan UUID")
    rule_id: Optional[str] = Field(None, description="Optional rule ID override")


class FindingFeedbackRecord(FindingFeedbackCreate):
    id: str
    finding_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
