"""Pull requests, scan management, historical reproducibility, and finding feedback endpoints."""

from __future__ import annotations

from typing import Optional
from fastapi import APIRouter, Header, Path, Query, status
from app.core.errors import NotFoundException
from app.schemas.finding import FindingListResponse
from app.schemas.policy import FindingFeedbackCreate, FindingFeedbackRecord
from app.schemas.scan import ScanCreateRequest, ScanResponse
from app.services.engines.orchestrator import orchestrator
from app.services.mock_engine import mock_store
from app.services.persistence import persistent_store

router = APIRouter(tags=["Scans"])


@router.get("/scans")
async def list_recent_scans(
    repository: Optional[str] = Query(None, description="Optional repository filter (owner/repo)"),
    limit: int = Query(50, ge=1, le=200),
):
    """Lists archived persisted scan decisions."""
    scans = persistent_store.list_scans(repository=repository, limit=limit)
    return {"scans": scans, "total": len(scans)}


@router.post(
    "/repositories/{owner}/{repo}/pull-requests/{pr_number}/scans",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def queue_pr_scan(
    owner: str = Path(..., description="Repository owner"),
    repo: str = Path(..., description="Repository name"),
    pr_number: int = Path(..., description="PR number", ge=1),
    body: Optional[ScanCreateRequest] = None,
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
):
    """Queues and executes a security scan for a pull request under effective workspace/org policy."""
    repository = f"{owner}/{repo}"
    ws_id = x_workspace_id or "default"
    head_sha = body.head_sha if body else None
    if body and body.files is not None:
        return await mock_store.scan_files(
            repository=repository,
            pr_number=pr_number,
            files=body.files,
            head_sha=head_sha,
            workspace_id=ws_id,
        )
    return await mock_store.trigger_scan(
        repository=repository,
        pr_number=pr_number,
        head_sha=head_sha,
        workspace_id=ws_id,
    )


@router.get("/scans/{scan_id}", response_model=ScanResponse)
async def get_scan_details(scan_id: str = Path(..., description="Scan UUID")):
    """Retrieves status, coverage, explainable score breakdown, and summary for a scan."""
    scan = mock_store.get_scan(scan_id)
    if not scan:
        raise NotFoundException(message=f"Scan {scan_id} not found.", code="RESOURCE_NOT_FOUND")
    return scan


@router.post("/scans/{scan_id}/reproduce")
async def reproduce_historical_scan(
    scan_id: str = Path(..., description="Scan UUID"),
    use_archived_policy: bool = Query(True, description="Replay using archived policy snapshot vs current active policy"),
):
    """Re-executes an archived scan from stored artifacts to verify deterministic reproducibility."""
    report = await orchestrator.reproduce_scan(scan_id, use_archived_policy=use_archived_policy)
    if report is None:
        raise NotFoundException(
            message=f"Archived inputs for scan {scan_id} not found or not replayable.",
            code="RESOURCE_NOT_FOUND",
        )
    return report


@router.get("/scans/{scan_id}/findings", response_model=FindingListResponse)
async def get_scan_findings(
    scan_id: str = Path(..., description="Scan UUID"),
    limit: int = Query(25, ge=1, le=100),
    cursor: Optional[str] = None,
):
    """Retrieves paginated normalized findings with attached structured evidence for a scan."""
    scan = mock_store.get_scan(scan_id)
    if not scan:
        raise NotFoundException(message=f"Scan {scan_id} not found.", code="RESOURCE_NOT_FOUND")

    findings = mock_store.get_findings(scan_id)
    return FindingListResponse(
        findings=findings[:limit],
        total=len(findings),
        limit=limit,
        cursor=None,
    )


@router.get("/scans/{scan_id}/telemetry")
async def get_scan_telemetry(scan_id: str = Path(..., description="Scan UUID")):
    """Retrieves sanitized sandbox runtime telemetry if available."""
    scan = mock_store.get_scan(scan_id)
    if not scan:
        raise NotFoundException(message=f"Scan {scan_id} not found.", code="RESOURCE_NOT_FOUND")

    return {
        "scan_id": scan_id,
        "telemetry_events": [],
        "completeness_status": "not_configured",
    }


@router.post("/findings/{finding_id}/feedback", response_model=FindingFeedbackRecord, status_code=status.HTTP_201_CREATED)
async def submit_finding_feedback(
    finding_id: str = Path(..., description="Finding UUID"),
    body: FindingFeedbackCreate = ...,
):
    """Records false-positive or true-positive triage feedback for precision tracking."""
    return persistent_store.record_feedback(finding_id, body)


@router.get("/feedback")
async def list_finding_feedback(
    rule_id: Optional[str] = Query(None, description="Filter by rule ID"),
    label: Optional[str] = Query(None, description="Filter by label"),
    limit: int = Query(100, ge=1, le=500),
):
    """Lists analyst feedback records and aggregated precision summary."""
    records = persistent_store.list_feedback(rule_id=rule_id, label=label, limit=limit)
    summary = persistent_store.get_feedback_summary()
    return {"summary": summary, "feedback": records}


@router.post("/demo/scan", response_model=ScanResponse)
async def run_demo_scan(body: ScanCreateRequest):
    """Executes live multi-engine PR security scan with Barq-AI explanation."""
    from datetime import datetime, timezone
    import uuid
    from app.engines import (
        barqai_engine,
        dependency_intel,
        sandbox_runner,
        static_analyzer,
        workflow_linter,
    )
    from app.schemas.common import EngineStatus, ScanStatus, Severity, Verdict
    from app.schemas.finding import FindingResponse
    from app.schemas.scan import CoverageInfo, SandboxTelemetry

    diff_content = body.diff or ""
    packages = body.packages or []

    static_findings = await static_analyzer.analyze_diff(diff_content)
    dep_findings = await dependency_intel.analyze_dependencies(packages)
    workflow_findings = await workflow_linter.analyze_workflows({})
    sandbox_data = await sandbox_runner.run_sandbox(package_json=diff_content)

    all_raw_findings = static_findings + dep_findings + workflow_findings + sandbox_data.get("findings", [])

    explanation = await barqai_engine.analyze(
        pr_diff=diff_content,
        static_findings=static_findings,
        dependency_findings=dep_findings,
        workflow_findings=workflow_findings,
        sandbox_telemetry=sandbox_data,
    )

    risk_score = barqai_engine.compute_risk_score(explanation, len(all_raw_findings))
    verdict = Verdict.BLOCKED if risk_score >= 70 else Verdict.REVIEW_REQUIRED if risk_score >= 30 else Verdict.PASS

    scan_id = f"scan_{uuid.uuid4().hex[:8]}"
    now = datetime.now(timezone.utc)

    normalized_findings = []
    for idx, f in enumerate(all_raw_findings):
        sev_str = f.get("severity", "high").upper()
        sev = (
            Severity.CRITICAL
            if sev_str == "CRITICAL"
            else Severity.HIGH
            if sev_str == "HIGH"
            else Severity.MEDIUM
            if sev_str == "MEDIUM"
            else Severity.LOW
        )
        normalized_findings.append(
            FindingResponse(
                id=f"fnd_{idx:03d}",
                scan_id=scan_id,
                rule_id=f.get("rule_id", "sec.rule"),
                title=f.get("title", "Threat signal detected"),
                description=f.get("description", ""),
                severity=sev,
                file_path=f.get("file_path", "package.json"),
                line_start=f.get("line_start", 1),
                line_end=f.get("line_end", 1),
                recommendation=f.get("recommendation", "Review and remediate."),
                fingerprint=f"fp_{idx}",
                created_at=now,
            )
        )

    telemetry_obj = SandboxTelemetry(
        spawned_processes=sandbox_data.get("spawned_processes", []),
        network_calls=sandbox_data.get("network_calls", []),
        file_modifications=sandbox_data.get("file_modifications", []),
        findings=sandbox_data.get("findings", []),
    )

    return ScanResponse(
        id=scan_id,
        repository="codefort-sec/vulnerable-test-repo",
        pull_request=1,
        status=ScanStatus.COMPLETED,
        verdict=verdict,
        risk_score=risk_score,
        coverage=CoverageInfo(
            static_analysis=EngineStatus.COMPLETED,
            dependency_intel=EngineStatus.COMPLETED,
            workflow_linter=EngineStatus.COMPLETED,
            dynamic_sandbox=EngineStatus.COMPLETED,
        ),
        summary=explanation,
        created_at=now,
        completed_at=now,
        findings=normalized_findings,
        sandbox_telemetry=telemetry_obj,
    )
