"""Deterministic security policy evaluator, exception matcher, and explainable risk scorer."""

from __future__ import annotations

import fnmatch
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from app.schemas.common import EngineStatus, Severity, Verdict
from app.schemas.finding import FindingBase
from app.schemas.policy import (
    PolicyConfig,
    PolicyExceptionRecord,
    ScoreBreakdown,
    ScoreContribution,
)
from app.schemas.scan import CoverageInfo
from app.services.rules import (
    RULESET_VERSION,
    SCORING_VERSION,
    SEVERITY_BASE_WEIGHTS,
    resolve_rule_definition,
)


def _normalize_severity(raw: Any) -> Severity:
    if isinstance(raw, Severity):
        return raw
    if isinstance(raw, str):
        try:
            return Severity(raw.upper())
        except ValueError:
            return Severity.MEDIUM
    return Severity.MEDIUM


def _extract_attr(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(name, default)
    return getattr(item, name, default)


def merge_org_and_repo_policy(
    org_policy: Optional[Dict[str, Any]] = None,
    repo_policy: Optional[Dict[str, Any]] = None,
) -> PolicyConfig:
    """Merges organization defaults with repository overrides while respecting org locked_fields."""
    merged: Dict[str, Any] = PolicyConfig().model_dump()

    org_clean = dict(org_policy or {})
    locked = list(org_clean.get("locked_fields") or [])
    for k, v in org_clean.items():
        if k in merged and v is not None:
            merged[k] = v

    for k, v in (repo_policy or {}).items():
        if k in merged and v is not None and k not in locked and k != "locked_fields":
            merged[k] = v

    merged["locked_fields"] = locked
    return PolicyConfig(**merged)


def finding_matches_exception(
    finding: Any,
    exception: PolicyExceptionRecord,
    now: Optional[datetime] = None,
) -> bool:
    """Evaluates whether an active, non-expired policy exception waives a finding."""
    if not exception.active:
        return False

    current_time = now or datetime.now(timezone.utc)
    if exception.expires_at is not None:
        exp = exception.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= current_time:
            return False

    # Require at least one matcher constraint (rule_id, fingerprint, or file_path)
    if not any([exception.rule_id, exception.fingerprint, exception.file_path]):
        return False

    if exception.fingerprint:
        if _extract_attr(finding, "fingerprint") != exception.fingerprint:
            return False

    if exception.file_path:
        f_path = _extract_attr(finding, "file_path") or ""
        if not fnmatch.fnmatch(f_path, exception.file_path):
            return False

    if exception.rule_id:
        r_id = _extract_attr(finding, "rule_id") or ""
        if not fnmatch.fnmatch(r_id, exception.rule_id):
            return False

    return True


def calculate_backend_risk_score(findings: List[Any]) -> Tuple[int, str]:
    """Computes deterministic risk score (0-100) and classification from active findings."""
    active_findings = [
        f for f in findings if not bool(_extract_attr(f, "suppressed_by_exception", False))
    ]
    if not active_findings:
        return 0, "CLEAN"

    has_critical = False
    has_high = False
    has_medium = False
    raw_points = 0

    for f in active_findings:
        sev = _normalize_severity(_extract_attr(f, "severity"))
        weight = SEVERITY_BASE_WEIGHTS.get(sev, 0)
        raw_points += weight
        if sev == Severity.CRITICAL:
            has_critical = True
        elif sev == Severity.HIGH:
            has_high = True
        elif sev == Severity.MEDIUM:
            has_medium = True

    if has_critical:
        risk_score = min(100, 85 + max(0, raw_points - 10) * 3)
        risk_level = "CRITICAL" if risk_score >= 90 else "HIGH"
    elif has_high:
        risk_score = min(74, 74 + max(0, raw_points - 7) * 2)
        risk_level = "HIGH"
    elif has_medium:
        risk_score = min(49, 30 + max(0, raw_points - 4) * 3)
        risk_level = "MEDIUM"
    else:
        risk_score = min(25, max(1, raw_points * 3))
        risk_level = "LOW"

    return risk_score, risk_level


def evaluate_policy_explained(
    findings: List[Any],
    coverage: CoverageInfo,
    policy: Optional[PolicyConfig] = None,
    exceptions: Optional[List[PolicyExceptionRecord]] = None,
    now: Optional[datetime] = None,
    diff_retrieval_error: Optional[str] = None,
) -> Tuple[Verdict, int, ScoreBreakdown]:
    """Evaluates findings, exceptions, engine coverage, and policies with a full ScoreBreakdown."""
    cfg = policy or PolicyConfig()
    active_exceptions = exceptions or []
    current_time = now or datetime.now(timezone.utc)

    contributions: List[ScoreContribution] = []
    active_findings: List[Any] = []
    applied_exc_ids: List[str] = []
    raw_points = 0

    for idx, f in enumerate(findings):
        f_id = str(_extract_attr(f, "id") or f"fnd_{idx:03d}")
        rule_id = str(_extract_attr(f, "rule_id") or "security.audit")
        rule_meta = resolve_rule_definition(rule_id)
        rule_ver = str(_extract_attr(f, "rule_version") or rule_meta.version)
        category = str(_extract_attr(f, "category") or rule_meta.category)
        sev = _normalize_severity(_extract_attr(f, "severity"))
        confidence = float(_extract_attr(f, "confidence") or 0.9)
        weight = SEVERITY_BASE_WEIGHTS.get(sev, rule_meta.weight)

        matched_exc: Optional[PolicyExceptionRecord] = None
        for exc in active_exceptions:
            if finding_matches_exception(f, exc, now=current_time):
                matched_exc = exc
                break

        if matched_exc is not None:
            if isinstance(f, dict):
                f["suppressed_by_exception"] = True
                f["exception_id"] = matched_exc.id
            elif hasattr(f, "suppressed_by_exception"):
                f.suppressed_by_exception = True
                f.exception_id = matched_exc.id
            if matched_exc.id not in applied_exc_ids:
                applied_exc_ids.append(matched_exc.id)

            contributions.append(
                ScoreContribution(
                    finding_id=f_id,
                    rule_id=rule_id,
                    rule_version=rule_ver,
                    category=category,
                    severity=sev.value,
                    base_weight=weight,
                    confidence=confidence,
                    contribution=0,
                    suppressed=True,
                    exception_id=matched_exc.id,
                    reason=f"Waived by policy exception {matched_exc.id}: {matched_exc.reason}",
                )
            )
            continue

        raw_points += weight
        active_findings.append(f)
        contributions.append(
            ScoreContribution(
                finding_id=f_id,
                rule_id=rule_id,
                rule_version=rule_ver,
                category=category,
                severity=sev.value,
                base_weight=weight,
                confidence=confidence,
                contribution=weight,
                suppressed=False,
                reason=f"{sev.value} severity ({category}) contributed +{weight} base risk points",
            )
        )

    risk_score, risk_level = calculate_backend_risk_score(active_findings)

    # Check fail-closed missing PR diff or required engine failures
    failed_engines: List[str] = []
    if cfg.require_static and coverage.static_analysis == EngineStatus.FAILED:
        failed_engines.append("static_analysis")
    if cfg.require_dependency and coverage.dependency_intel == EngineStatus.FAILED:
        failed_engines.append("dependency_intel")
    if cfg.require_workflow and coverage.workflow_linter == EngineStatus.FAILED:
        failed_engines.append("workflow_linter")

    thresholds_snapshot = {
        "block_threshold": cfg.block_threshold,
        "review_threshold": cfg.review_threshold,
        "block_on_critical": cfg.block_on_critical,
        "review_on_high": cfg.review_on_high,
        "fail_closed_on_missing_diff": cfg.fail_closed_on_missing_diff,
    }

    if diff_retrieval_error and cfg.fail_closed_on_missing_diff:
        fail_score = max(risk_score, 50)
        breakdown = ScoreBreakdown(
            scoring_version=SCORING_VERSION,
            ruleset_version=RULESET_VERSION,
            raw_points=raw_points,
            final_score=fail_score,
            risk_level="HIGH" if fail_score >= 50 else risk_level,
            verdict=Verdict.SCAN_ERROR,
            applied_thresholds=thresholds_snapshot,
            decision_rationale=(
                f"Fail-closed SCAN_ERROR: PR diff/files could not be retrieved ({diff_retrieval_error}). "
                "CodeFort never emits PASS when PR contents are unverified."
            ),
            contributions=contributions,
            suppressed_count=len(findings) - len(active_findings),
            exceptions_applied=applied_exc_ids,
        )
        return Verdict.SCAN_ERROR, fail_score, breakdown

    if failed_engines:
        fail_score = max(risk_score, 50)
        breakdown = ScoreBreakdown(
            scoring_version=SCORING_VERSION,
            ruleset_version=RULESET_VERSION,
            raw_points=raw_points,
            final_score=fail_score,
            risk_level="HIGH" if fail_score >= 50 else risk_level,
            verdict=Verdict.SCAN_ERROR,
            applied_thresholds=thresholds_snapshot,
            decision_rationale=f"Fail-closed SCAN_ERROR: required engine(s) failed ({', '.join(failed_engines)}).",
            contributions=contributions,
            suppressed_count=len(findings) - len(active_findings),
            exceptions_applied=applied_exc_ids,
        )
        return Verdict.SCAN_ERROR, fail_score, breakdown

    has_critical = any(_normalize_severity(_extract_attr(f, "severity")) == Severity.CRITICAL for f in active_findings)
    has_high = any(_normalize_severity(_extract_attr(f, "severity")) == Severity.HIGH for f in active_findings)

    if (cfg.block_on_critical and has_critical) or risk_score >= cfg.block_threshold:
        verdict = Verdict.BLOCKED
        rationale = (
            f"BLOCKED: risk_score={risk_score}/100 against block_threshold={cfg.block_threshold} "
            f"(active_findings={len(active_findings)}, critical={has_critical})."
        )
    elif (cfg.review_on_high and has_high) or risk_score >= cfg.review_threshold:
        verdict = Verdict.REVIEW_REQUIRED
        rationale = (
            f"REVIEW_REQUIRED: risk_score={risk_score}/100 exceeded review_threshold={cfg.review_threshold} "
            f"without triggering hard block (block_threshold={cfg.block_threshold})."
        )
    else:
        verdict = Verdict.PASS
        if applied_exc_ids:
            rationale = (
                f"PASS: risk_score={risk_score}/100 below thresholds; "
                f"{len(findings) - len(active_findings)} finding(s) waived via {', '.join(applied_exc_ids)}."
            )
        else:
            rationale = f"PASS: risk_score={risk_score}/100 within policy baseline ({len(active_findings)} low/info findings)."

    breakdown = ScoreBreakdown(
        scoring_version=SCORING_VERSION,
        ruleset_version=RULESET_VERSION,
        raw_points=raw_points,
        final_score=risk_score,
        risk_level=risk_level,
        verdict=verdict,
        applied_thresholds=thresholds_snapshot,
        decision_rationale=rationale,
        contributions=contributions,
        suppressed_count=len(findings) - len(active_findings),
        exceptions_applied=applied_exc_ids,
    )
    return verdict, risk_score, breakdown


def evaluate_policy(
    findings: List[FindingBase],
    coverage: CoverageInfo,
    require_static: bool = True,
    require_dependency: bool = True,
    require_workflow: bool = True,
    policy: Optional[PolicyConfig] = None,
    exceptions: Optional[List[PolicyExceptionRecord]] = None,
) -> Tuple[Verdict, int]:
    """Backward-compatible wrapper returning (Verdict, risk_score)."""
    cfg = policy or PolicyConfig(
        require_static=require_static,
        require_dependency=require_dependency,
        require_workflow=require_workflow,
    )
    verdict, risk_score, _breakdown = evaluate_policy_explained(
        findings=findings,
        coverage=coverage,
        policy=cfg,
        exceptions=exceptions,
    )
    return verdict, risk_score
