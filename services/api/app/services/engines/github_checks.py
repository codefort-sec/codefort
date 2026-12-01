"""GitHub Checks API integration for publishing security scan results to pull requests.

Publishes check runs with fail-closed conclusions (success, neutral, failure),
line-level annotations, evidence-linked Markdown summaries, and scan audit URLs.
"""

from __future__ import annotations

import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import httpx

from app.core.config import settings

logger = logging.getLogger("codefort.github_checks")

# In-memory registry of published check runs for testing, verification, and audit trail
_published_checks: List[Dict[str, Any]] = []

VERDICT_CONCLUSIONS: Dict[str, str] = {
    "PASS": "success",
    "REVIEW": "neutral",
    "BLOCK": "failure",
    "SCAN_ERROR": "failure",
    "SUCCESS": "success",
    "NEUTRAL": "neutral",
    "FAILURE": "failure",
    "REVIEW_REQUIRED": "neutral",
    "BLOCKED": "failure",
}


def normalize_verdict(verdict: str) -> str:
    """Normalizes input verdict string to canonical PASS, REVIEW, BLOCK, or SCAN_ERROR."""
    v_upper = verdict.strip().upper()
    if v_upper in ("PASS", "SUCCESS", "CLEAN"):
        return "PASS"
    if v_upper in ("BLOCK", "BLOCKED", "FAILURE", "CRITICAL"):
        return "BLOCK"
    if v_upper in ("SCAN_ERROR", "ERROR", "FAILED"):
        return "SCAN_ERROR"
    if v_upper in ("REVIEW", "REVIEW_REQUIRED", "NEUTRAL", "WARNING"):
        return "REVIEW"
    if v_upper in VERDICT_CONCLUSIONS:
        return v_upper
    raise ValueError(f"Invalid security verdict: {verdict}")


async def publish_check(
    owner: str,
    repo: str,
    head_sha: str,
    installation_token: Optional[str] = None,
    verdict: str = "REVIEW",
    summary: str = "",
    annotations: Optional[List[Dict[str, Any]]] = None,
    details_url: Optional[str] = None,
    external_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Publishes a Check Run to the GitHub Checks API for a commit SHA."""
    canonical_verdict = normalize_verdict(verdict)
    conclusion = VERDICT_CONCLUSIONS.get(canonical_verdict)
    if not conclusion:
        raise ValueError(f"Invalid security verdict: {verdict}")

    output: Dict[str, Any] = {
        "title": f"CODEFORT: {canonical_verdict}",
        "summary": summary or f"CODEFORT Security analysis completed with verdict: {canonical_verdict}",
    }
    if annotations:
        output["annotations"] = annotations[:50]

    payload: Dict[str, Any] = {
        "name": "CODEFORT Security",
        "head_sha": head_sha,
        "status": "completed",
        "conclusion": conclusion,
        "output": output,
    }
    if details_url:
        payload["details_url"] = details_url
    if external_id:
        payload["external_id"] = external_id

    token = installation_token or getattr(settings, "GITHUB_TOKEN", None) or os.environ.get("GITHUB_TOKEN")

    check_record: Dict[str, Any] = {
        "id": int(uuid.uuid4().int % 10_000_000),
        "owner": owner,
        "repo": repo,
        "head_sha": head_sha,
        "verdict": canonical_verdict,
        "conclusion": conclusion,
        "details_url": details_url,
        "external_id": external_id,
        "payload": payload,
        "published_at": datetime.now(timezone.utc).isoformat(),
        "simulated": True,
    }

    if token and os.environ.get("CODEFORT_OFFLINE_MODE", "").lower() not in ("1", "true", "yes"):
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "CODEFORT-Security-Scanner",
        }
        url = f"https://api.github.com/repos/{owner}/{repo}/check-runs"
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                res = await client.post(url, json=payload, headers=headers)
                if res.status_code in (200, 201):
                    api_data = res.json()
                    check_record["id"] = api_data.get("id", check_record["id"])
                    check_record["html_url"] = api_data.get("html_url")
                    check_record["simulated"] = False
                    logger.info("Successfully published GitHub check run %s to %s/%s", check_record["id"], owner, repo)
                else:
                    logger.warning(
                        "GitHub Checks API returned %s: %s (recorded fail-safe local check)",
                        res.status_code,
                        res.text[:200],
                    )
        except Exception as err:
            logger.warning("Error communicating with GitHub Checks API: %s (recorded fail-safe local check)", err)

    _published_checks.append(check_record)
    return check_record


def format_check_summary(
    verdict: str,
    risk_score: int,
    barqai_summary: Any,
    findings: List[Any],
    remediation_text: Optional[str] = None,
    score_breakdown: Optional[Any] = None,
    scan_id: Optional[str] = None,
) -> str:
    """Formats a reproducible, evidence-backed Markdown summary for GitHub Checks."""
    v_upper = verdict.strip().upper()
    if v_upper == "PASS":
        badge = "🟢 PASS"
    elif v_upper == "REVIEW":
        badge = "🟡 REVIEW REQUIRED"
    elif v_upper == "SCAN_ERROR":
        badge = "🔴 SCAN ERROR (FAIL-CLOSED)"
    else:
        badge = "🔴 BLOCKED"

    lines = [
        f"## CODEFORT Security Check — {badge}",
        f"**Risk Score:** `{risk_score}/100` | **Verdict:** `{v_upper}`",
    ]
    if scan_id:
        lines.append(f"**Audit Scan ID:** `{scan_id}` | **Dashboard:** https://codefort-web.vercel.app/scans/{scan_id}")
    lines.append("")

    if score_breakdown is not None:
        rationale = getattr(score_breakdown, "decision_rationale", None) or (
            score_breakdown.get("decision_rationale") if isinstance(score_breakdown, dict) else None
        )
        scoring_ver = getattr(score_breakdown, "scoring_version", None) or (
            score_breakdown.get("scoring_version") if isinstance(score_breakdown, dict) else None
        )
        ruleset_ver = getattr(score_breakdown, "ruleset_version", None) or (
            score_breakdown.get("ruleset_version") if isinstance(score_breakdown, dict) else None
        )
        if rationale:
            lines.append(f"**Policy Rationale:** {rationale}")
        if scoring_ver or ruleset_ver:
            lines.append(f"**Versions:** Ruleset `{ruleset_ver or '2026.12.0'}` / Scoring `{scoring_ver or '2.0.0'}`")
        lines.append("")

    lines.append("### 🧠 BARQAI Security Intelligence")

    if hasattr(barqai_summary, "what_changed"):
        lines.append(f"**What Changed:** {barqai_summary.what_changed}")
    elif isinstance(barqai_summary, dict) and "what_changed" in barqai_summary:
        lines.append(f"**What Changed:** {barqai_summary['what_changed']}")

    if hasattr(barqai_summary, "why_it_matters"):
        lines.append(f"**Impact Assessment:** {barqai_summary.why_it_matters}")
    elif isinstance(barqai_summary, dict) and "why_it_matters" in barqai_summary:
        lines.append(f"**Impact Assessment:** {barqai_summary['why_it_matters']}")

    ev_list = (
        barqai_summary.evidence_observed
        if hasattr(barqai_summary, "evidence_observed")
        else (barqai_summary.get("evidence_observed") if isinstance(barqai_summary, dict) else None)
    )
    if ev_list:
        lines.append("")
        lines.append("**Evidence Observed:**")
        for ev in ev_list[:5]:
            lines.append(f"- {ev}")

    lines.append("")
    lines.append("### 🔍 Detected Security Findings")

    active = [
        f
        for f in findings
        if not (getattr(f, "suppressed_by_exception", False) or (isinstance(f, dict) and f.get("suppressed_by_exception")))
    ]
    waived = [
        f
        for f in findings
        if (getattr(f, "suppressed_by_exception", False) or (isinstance(f, dict) and f.get("suppressed_by_exception")))
    ]

    if not active:
        lines.append("✅ No active security vulnerabilities or suspicious supply chain indicators detected.")
    else:
        for f in active[:10]:
            title = getattr(f, "title", None) or (f.get("title") if isinstance(f, dict) else "Security finding")
            sev = getattr(f, "severity", None) or (f.get("severity") if isinstance(f, dict) else "MEDIUM")
            sev_str = sev.value.upper() if hasattr(sev, "value") else str(sev).upper()
            file_path = getattr(f, "file_path", None) or (f.get("file_path") if isinstance(f, dict) else "")
            line_no = getattr(f, "line_start", None) or (f.get("line_start") if isinstance(f, dict) else "")
            ev_id = getattr(f, "evidence_id", None) or (f.get("evidence_id") if isinstance(f, dict) else None)
            loc = f" (`{file_path}:{line_no}`)" if file_path else ""
            ev_tag = f" `[EVIDENCE: {ev_id}]`" if ev_id else ""
            lines.append(f"- **[{sev_str}]** {title}{loc}{ev_tag}")

    if waived:
        lines.append("")
        lines.append(f"*Waived by active policy exceptions ({len(waived)}):*")
        for f in waived[:5]:
            title = getattr(f, "title", None) or (f.get("title") if isinstance(f, dict) else "Finding")
            exc_id = getattr(f, "exception_id", None) or (f.get("exception_id") if isinstance(f, dict) else "waived")
            lines.append(f"- ~~{title}~~ *(Exception `{exc_id}`)*")

    lines.append("")
    lines.append("### 🛠️ Remediation & Recommendations")
    if remediation_text:
        lines.append(remediation_text)
    elif hasattr(barqai_summary, "recommended_actions") and barqai_summary.recommended_actions:
        for action in barqai_summary.recommended_actions[:4]:
            lines.append(f"- {action}")
    else:
        lines.append("- Review modified code and verified security findings prior to merging.")

    lines.append("")
    lines.append("---")
    lines.append("*Automated analysis by CODEFORT Security Engine & BARQAI Intelligence.*")

    return "\n".join(lines)


def format_check_annotations(findings: List[Any]) -> List[Dict[str, Any]]:
    """Converts active normalized findings into GitHub Checks API line-level annotations."""
    annotations: List[Dict[str, Any]] = []

    for f in findings:
        is_waived = getattr(f, "suppressed_by_exception", False) or (
            isinstance(f, dict) and f.get("suppressed_by_exception")
        )
        if is_waived:
            continue

        file_path = getattr(f, "file_path", None) or (f.get("file_path") if isinstance(f, dict) else None)
        if not file_path:
            continue

        line_start = getattr(f, "line_start", None) or (f.get("line_start") if isinstance(f, dict) else 1) or 1
        line_end = getattr(f, "line_end", None) or (f.get("line_end") if isinstance(f, dict) else line_start) or line_start

        sev = getattr(f, "severity", None) or (f.get("severity") if isinstance(f, dict) else "MEDIUM")
        sev_str = (sev.value.upper() if hasattr(sev, "value") else str(sev)).upper()

        if sev_str in ("CRITICAL", "HIGH"):
            level = "failure"
        elif sev_str == "MEDIUM":
            level = "warning"
        else:
            level = "notice"

        title = getattr(f, "title", None) or (f.get("title") if isinstance(f, dict) else "Security finding")
        desc = getattr(f, "description", None) or (f.get("description") if isinstance(f, dict) else title)
        recomm = getattr(f, "recommendation", None) or (f.get("recommendation") if isinstance(f, dict) else "")
        ev_id = getattr(f, "evidence_id", None) or (f.get("evidence_id") if isinstance(f, dict) else "")

        msg = desc
        if ev_id:
            msg += f"\nEvidence: {ev_id}"
        if recomm:
            msg += f"\nRecommendation: {recomm}"

        annotations.append({
            "path": file_path,
            "start_line": max(1, line_start),
            "end_line": max(1, line_end),
            "annotation_level": level,
            "title": f"CODEFORT: {title[:60]}",
            "message": msg[:500],
        })

    return annotations


def get_published_checks(head_sha: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves all published check runs or checks matching a specific commit SHA."""
    if head_sha:
        return [c for c in _published_checks if c.get("head_sha") == head_sha]
    return list(_published_checks)


def clear_published_checks() -> None:
    """Clears the in-memory checks registry (useful between test cases)."""
    _published_checks.clear()
