"""GitHub Pull Request Webhook handler and fail-closed automated scanning pipeline."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import uuid
from typing import Any, Dict, Optional

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Request, status

from app.core.config import settings
from app.core.errors import BadRequestException, ForbiddenException
from app.schemas.common import Verdict
from app.schemas.scan import ScanResponse
from app.services.engines.github_checks import (
    format_check_annotations,
    format_check_summary,
    publish_check,
)
from app.services.engines.orchestrator import orchestrator
from app.services.mock_engine import mock_store
from app.services.persistence import persistent_store

logger = logging.getLogger("codefort.github_webhooks")

router = APIRouter(tags=["GitHub Webhooks"])


class WebhookSignatureException(ForbiddenException):
    """Exception for invalid or missing webhook signatures (HTTP 403)."""

    def __init__(self, message: str = "Invalid GitHub signature", code: str = "INVALID_SIGNATURE"):
        super().__init__(message=message, code=code)


class MissingDeliveryException(BadRequestException):
    """Exception for missing delivery ID header (HTTP 400)."""

    def __init__(self, message: str = "Missing delivery ID", code: str = "MISSING_DELIVERY_ID"):
        super().__init__(message=message, code=code)


def verify_github_signature(body: bytes, secret: str, signature: Optional[str]) -> bool:
    """Verifies HMAC SHA-256 webhook signature, failing closed outside explicit local skip."""
    env = (getattr(settings, "ENVIRONMENT", "development") or "development").lower()
    if not secret or secret == "skip":
        if env in ("production", "staging"):
            raise WebhookSignatureException(message="Webhook secret must be configured in production")
        return True

    if not signature:
        raise WebhookSignatureException(message="Missing webhook signature")

    expected_prefix = "sha256="
    if not signature.startswith(expected_prefix):
        raise WebhookSignatureException(message="Invalid GitHub signature format")

    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    expected = f"sha256={digest}"

    if not hmac.compare_digest(expected, signature):
        raise WebhookSignatureException(message="Invalid GitHub signature")

    return True


async def process_pull_request(
    owner: str,
    repo_name: str,
    pr_number: int,
    head_sha: str,
    installation_id: Optional[int] = None,
    payload: Optional[Dict[str, Any]] = None,
    installation_token: Optional[str] = None,
) -> ScanResponse:
    """Executes unified PR scan pipeline via ScanOrchestrator and publishes a GitHub Check Run."""
    repo_full_name = f"{owner}/{repo_name}"
    scan_id = f"scan_{uuid.uuid4().hex[:8]}"
    logger.info("Starting PR scan %s for %s #%s (commit: %s)", scan_id, repo_full_name, pr_number, head_sha)

    payload_dict = payload or {}
    files: Dict[str, str] = {}
    diff_err: Optional[str] = None

    if "_mock_files" in payload_dict and isinstance(payload_dict["_mock_files"], dict):
        files = payload_dict["_mock_files"]
    elif "files" in payload_dict and isinstance(payload_dict["files"], dict):
        files = payload_dict["files"]
    else:
        files, diff_err = await mock_store._resolve_pr_files_strict(repo_full_name, pr_number)

    scan, all_findings = await orchestrator.execute_scan(
        repository=repo_full_name,
        pull_request=pr_number,
        files=files,
        scan_id=scan_id,
        head_sha=head_sha,
        diff_retrieval_error=diff_err,
    )

    mock_store.scans[scan.id] = scan
    mock_store.findings_by_scan[scan.id] = all_findings
    mock_store.pr_latest_scan[f"{repo_full_name}#{pr_number}"] = scan.id

    if scan.verdict == Verdict.BLOCKED:
        verdict_str = "BLOCK"
    elif scan.verdict == Verdict.SCAN_ERROR:
        verdict_str = "SCAN_ERROR"
    elif scan.verdict == Verdict.REVIEW_REQUIRED:
        verdict_str = "REVIEW"
    else:
        verdict_str = "PASS"

    check_summary_md = format_check_summary(
        verdict=verdict_str,
        risk_score=scan.risk_score or 0,
        barqai_summary=scan.summary,
        findings=all_findings,
        score_breakdown=scan.score_breakdown,
        scan_id=scan.id,
    )
    annotations = format_check_annotations(all_findings)

    try:
        await publish_check(
            owner=owner,
            repo=repo_name,
            head_sha=head_sha,
            installation_token=installation_token,
            verdict=verdict_str,
            summary=check_summary_md,
            annotations=annotations,
            details_url=f"https://codefort-web.vercel.app/scans/{scan.id}",
            external_id=scan.id,
        )
    except Exception as err:
        logger.error("Failed to publish check run to GitHub: %s", err)

    return scan


@router.post("/github/webhook", status_code=status.HTTP_202_ACCEPTED)
@router.post("/webhook", status_code=status.HTTP_202_ACCEPTED)
@router.post("/github", status_code=status.HTTP_202_ACCEPTED)
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_github_delivery: Optional[str] = Header(None, alias="x-github-delivery"),
    x_github_event: Optional[str] = Header(None, alias="x-github-event"),
    x_hub_signature_256: Optional[str] = Header(None, alias="x-hub-signature-256"),
):
    """Receives GitHub PR webhooks, validates HMAC SHA-256, deduplicates persistently, and queues scan."""
    body = await request.body()

    secret = os.getenv("GITHUB_WEBHOOK_SECRET") or settings.GITHUB_WEBHOOK_SECRET or ""
    sig_header = x_hub_signature_256 or request.headers.get("x-hub-signature-256")
    verify_github_signature(body, secret, sig_header)

    delivery_id = x_github_delivery or request.headers.get("x-github-delivery")
    if not delivery_id:
        raise MissingDeliveryException(message="Missing delivery ID")

    if persistent_store.has_webhook_delivery(delivery_id):
        return {
            "status": "ignored",
            "message": "Duplicate delivery ignored.",
            "delivery_id": delivery_id,
        }

    event = x_github_event or request.headers.get("x-github-event")
    if event != "pull_request":
        persistent_store.record_webhook_delivery(delivery_id, event or "unknown", status="IGNORED")
        return {
            "status": "ignored",
            "event": event,
            "message": f"Unsupported event '{event}'. Only 'pull_request' triggers automated scanning.",
        }

    try:
        payload = json.loads(body)
    except Exception:
        payload = await request.json()

    action = payload.get("action")
    pr = payload.get("pull_request", {})
    repo = payload.get("repository", {})

    owner_obj = repo.get("owner", {})
    owner = owner_obj.get("login") if isinstance(owner_obj, dict) else (owner_obj or "")
    if not owner and "/" in repo.get("full_name", ""):
        owner = repo["full_name"].split("/")[0]

    repo_name = repo.get("name") or (
        repo.get("full_name", "").split("/")[-1] if "/" in repo.get("full_name", "") else ""
    )

    persistent_store.record_webhook_delivery(
        delivery_id,
        event_name=event,
        action=action,
        repository=f"{owner}/{repo_name}" if owner and repo_name else None,
        status="IGNORED" if action not in ["opened", "synchronize", "reopened"] else "QUEUED",
    )

    if action not in ["opened", "synchronize", "reopened"]:
        return {
            "status": "ignored",
            "action": action,
            "message": f"Action '{action}' does not trigger a scan. Listening to: opened, synchronize, reopened.",
        }

    pr_number = pr.get("number")
    head_sha = pr.get("head", {}).get("sha", "0000000000000000000000000000000000000000")
    installation_id = payload.get("installation", {}).get("id")

    if not owner or not repo_name or not pr_number:
        raise HTTPException(
            status_code=400,
            detail="Invalid pull request payload: missing owner, repo, or number.",
        )

    background_tasks.add_task(
        process_pull_request,
        owner=owner,
        repo_name=repo_name,
        pr_number=pr_number,
        head_sha=head_sha,
        installation_id=installation_id,
        payload=payload,
    )

    return {
        "status": "queued",
        "delivery_id": delivery_id,
        "event": event,
        "action": action,
        "repository": f"{owner}/{repo_name}",
        "pull_request": pr_number,
        "head_sha": head_sha,
    }


def clear_processed_deliveries() -> None:
    """Clears persisted delivery IDs (useful between test runs)."""
    persistent_store.clear_webhook_deliveries()
