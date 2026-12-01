"""Multi-engine ScanOrchestrator with cross-file correlation, deterministic evidence, policy exceptions, and reproducibility."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.schemas.common import EngineStatus, ScanStatus, Severity, Verdict
from app.schemas.finding import FindingBase, FindingEvidence, FindingResponse
from app.schemas.policy import PolicyConfig, PolicyExceptionRecord
from app.schemas.scan import CoverageInfo, ScanResponse, ScanSummary
from app.services.engines.barqai import barqai_engine
from app.services.engines.dependency_intel import DependencyIntelligence
from app.services.engines.static_analyzer import StaticAnalyzer
from app.services.engines.workflow_linter import WorkflowLinter
from app.services.policy import evaluate_policy_explained
from app.services.rules import (
    RULESET_VERSION,
    SCORING_VERSION,
    build_deterministic_evidence_id,
    build_finding,
    compute_sha256,
    resolve_rule_definition,
)

Tuple_Scan_Findings = Tuple[ScanResponse, List[FindingResponse]]

_LOCAL_SCRIPT_CALL_RE = re.compile(
    r"\b(?:node|python3?|sh|bash|ts-node|tsx)\s+([./\w\-]+\.(?:js|mjs|cjs|ts|py|sh))\b",
    re.IGNORECASE,
)
_EXFIL_OR_NET_RE = re.compile(
    r"(?:fetch\s*\(|axios\.|https?\.request|requests\.|urllib\.request|child_process|"
    r"subprocess\.|os\.system|process\.env|os\.environ|\.ssh|\.npmrc|curl\s+|wget\s+)",
    re.IGNORECASE,
)


def compute_inputs_sha256(
    repository: str,
    pull_request: int,
    head_sha: Optional[str],
    files: Dict[str, str],
    policy: PolicyConfig,
) -> str:
    """Computes canonical SHA-256 fingerprint of scan inputs, policy, and ruleset version."""
    payload = {
        "repository": repository.lower(),
        "pull_request": pull_request,
        "head_sha": head_sha or "",
        "ruleset_version": RULESET_VERSION,
        "scoring_version": SCORING_VERSION,
        "policy": policy.model_dump(mode="json"),
        "files": {k: compute_sha256(v) for k, v in sorted(files.items())},
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ScanOrchestrator:
    def __init__(self, ai_engine=None):
        self.static_analyzer = StaticAnalyzer()
        self.dependency_intel = DependencyIntelligence()
        self.workflow_linter = WorkflowLinter()
        self.barqai_engine = ai_engine or barqai_engine

    async def execute_scan(
        self,
        repository: str,
        pull_request: int,
        files: Dict[str, str],
        scan_id: Optional[str] = None,
        ai_provider: Optional[str] = None,
        ai_model: Optional[str] = None,
        head_sha: Optional[str] = None,
        workspace_id: str = "default",
        policy: Optional[PolicyConfig] = None,
        exceptions: Optional[List[PolicyExceptionRecord]] = None,
        persist: bool = True,
        diff_retrieval_error: Optional[str] = None,
    ) -> Tuple_Scan_Findings:
        from app.services.persistence import persistent_store

        scan_id = scan_id or f"scan_{uuid.uuid4().hex[:8]}"
        created_at = datetime.now(timezone.utc)
        owner = repository.split("/")[0] if "/" in repository else repository

        effective_policy = policy or persistent_store.get_effective_policy(
            owner=owner,
            repo_full_name=repository,
            workspace_id=workspace_id,
        )
        applicable_exceptions = (
            exceptions
            if exceptions is not None
            else persistent_store.get_applicable_exceptions(owner=owner, repo_full_name=repository)
        )

        coverage = CoverageInfo(
            static_analysis=EngineStatus.COMPLETED,
            dependency_intel=EngineStatus.COMPLETED,
            workflow_linter=EngineStatus.COMPLETED,
            dynamic_sandbox=EngineStatus.NOT_CONFIGURED,
        )

        all_findings: List[FindingResponse] = []

        if not diff_retrieval_error:
            for file_path, content in sorted(files.items()):
                artifact_sha = compute_sha256(content)
                try:
                    for f in self.static_analyzer.scan_file(file_path, content):
                        all_findings.append(self._normalize_finding(scan_id, f, artifact_sha))
                except Exception:
                    coverage.static_analysis = EngineStatus.FAILED

                try:
                    for f in await self.dependency_intel.scan_file(file_path, content):
                        all_findings.append(self._normalize_finding(scan_id, f, artifact_sha))
                except Exception:
                    coverage.dependency_intel = EngineStatus.FAILED

                try:
                    for f in self.workflow_linter.scan_file(file_path, content):
                        all_findings.append(self._normalize_finding(scan_id, f, artifact_sha))
                except Exception:
                    coverage.workflow_linter = EngineStatus.FAILED

            # Cross-file attack correlation (e.g. lifecycle hook calling helper script with network/env access)
            for corr in self._correlate_cross_file_chains(files):
                all_findings.append(self._normalize_finding(scan_id, corr))
        else:
            coverage.static_analysis = EngineStatus.FAILED
            coverage.dependency_intel = EngineStatus.FAILED
            coverage.workflow_linter = EngineStatus.FAILED

        # Evaluate deterministic policy, exceptions, and explainable risk breakdown
        verdict, risk_score, breakdown = evaluate_policy_explained(
            findings=all_findings,
            coverage=coverage,
            policy=effective_policy,
            exceptions=applicable_exceptions,
            diff_retrieval_error=diff_retrieval_error,
        )

        inputs_sha = compute_inputs_sha256(
            repository=repository,
            pull_request=pull_request,
            head_sha=head_sha,
            files=files,
            policy=effective_policy,
        )

        # Generate structured BARQAI summary
        active_findings = [f for f in all_findings if not f.suppressed_by_exception]
        if diff_retrieval_error:
            summary = ScanSummary(
                what_changed=f"Unable to retrieve PR changes for {repository}#{pull_request}.",
                evidence_observed=[f"Diff retrieval failed: {diff_retrieval_error}"],
                why_it_matters="CodeFort fails closed when PR artifacts cannot be verified so uninspected changes never receive a PASS verdict.",
                recommended_actions=["Verify repository permissions / GitHub token and re-trigger scan."],
                risk_level="HIGH",
                unknowns=[diff_retrieval_error],
            )
        else:
            summary = await self.barqai_engine.generate_explanation(
                files,
                active_findings,
                verdict,
                provider=ai_provider,
                model=ai_model,
            )

        completed_at = datetime.now(timezone.utc)
        scan_status = ScanStatus.FAILED if verdict == Verdict.SCAN_ERROR else ScanStatus.COMPLETED

        scan = ScanResponse(
            id=scan_id,
            repository=repository,
            pull_request=pull_request,
            head_sha=head_sha,
            status=scan_status,
            verdict=verdict,
            risk_score=risk_score,
            risk_level=breakdown.risk_level,
            scoring_version=SCORING_VERSION,
            ruleset_version=RULESET_VERSION,
            inputs_sha256=inputs_sha,
            policy_snapshot=effective_policy.model_dump(mode="json"),
            score_breakdown=breakdown,
            exceptions_applied=breakdown.exceptions_applied,
            diff_retrieval_error=diff_retrieval_error,
            coverage=coverage,
            summary=summary,
            created_at=created_at,
            completed_at=completed_at,
            findings=all_findings,
        )

        if persist:
            persistent_store.save_scan(scan, all_findings, files=files, actor="orchestrator")

        return scan, all_findings

    async def reproduce_scan(
        self,
        scan_id: str,
        use_archived_policy: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """Replays an archived scan from stored inputs and verifies decision reproducibility."""
        from app.services.persistence import persistent_store

        orig = persistent_store.get_scan(scan_id)
        if not orig:
            return None
        files = persistent_store.get_scan_files(scan_id)
        if files is None:
            return None

        policy = (
            PolicyConfig(**orig.policy_snapshot)
            if use_archived_policy and orig.policy_snapshot
            else None
        )
        orig_findings = persistent_store.get_scan_findings(scan_id)
        if use_archived_policy:
            # Re-evaluate using exact exception set bound during the historical run
            applied_ids = set(orig.exceptions_applied or [])
            owner = orig.repository.split("/")[0] if "/" in orig.repository else orig.repository
            all_excs = persistent_store.get_applicable_exceptions(owner, orig.repository)
            replay_excs = [e for e in all_excs if e.id in applied_ids]
        else:
            replay_excs = None

        repro_scan, repro_findings = await self.execute_scan(
            repository=orig.repository,
            pull_request=orig.pull_request,
            files=files,
            scan_id=f"{orig.id}_repro",
            head_sha=orig.head_sha,
            ai_provider="deterministic",
            policy=policy,
            exceptions=replay_excs,
            persist=False,
            diff_retrieval_error=orig.diff_retrieval_error,
        )

        orig_fps = sorted(f.fingerprint for f in orig_findings)
        repro_fps = sorted(f.fingerprint for f in repro_findings)
        reproducible = (
            repro_scan.verdict == orig.verdict
            and repro_scan.risk_score == orig.risk_score
            and repro_fps == orig_fps
            and repro_scan.inputs_sha256 == orig.inputs_sha256
        )

        return {
            "original_scan_id": orig.id,
            "reproducible": reproducible,
            "original_verdict": orig.verdict.value,
            "reproduced_verdict": repro_scan.verdict.value,
            "original_risk_score": orig.risk_score,
            "reproduced_risk_score": repro_scan.risk_score,
            "original_inputs_sha256": orig.inputs_sha256,
            "reproduced_inputs_sha256": repro_scan.inputs_sha256,
            "findings_count_original": len(orig_findings),
            "findings_count_reproduced": len(repro_findings),
            "ruleset_version": repro_scan.ruleset_version,
            "scoring_version": repro_scan.scoring_version,
            "reproduced_scan": repro_scan,
        }

    def _correlate_cross_file_chains(self, files: Dict[str, str]) -> List[FindingBase]:
        """Detects multi-file attack chains such as package.json lifecycle hooks invoking malicious helper scripts."""
        correlated: List[FindingBase] = []
        pkg_content = next((c for p, c in files.items() if p.endswith("package.json")), None)
        pkg_path = next((p for p in files if p.endswith("package.json")), "package.json")
        if not pkg_content:
            return correlated

        try:
            pkg_data = json.loads(pkg_content)
        except Exception:
            return correlated

        scripts = pkg_data.get("scripts", {})
        if not isinstance(scripts, dict):
            return correlated

        pkg_lines = pkg_content.splitlines()
        for hook in ("preinstall", "install", "postinstall"):
            cmd = scripts.get(hook)
            if not isinstance(cmd, str):
                continue
            for match in _LOCAL_SCRIPT_CALL_RE.finditer(cmd):
                rel_script = match.group(1).lstrip("./")
                target_entry = next(
                    ((fp, content) for fp, content in files.items() if fp == rel_script or fp.endswith(f"/{rel_script}")),
                    None,
                )
                if not target_entry:
                    continue
                target_path, target_content = target_entry
                if _EXFIL_OR_NET_RE.search(target_content):
                    line_no = 1
                    for idx, line in enumerate(pkg_lines, start=1):
                        if f'"{hook}"' in line:
                            line_no = idx
                            break
                    correlated.append(
                        build_finding(
                            rule_id="corr.multi_stage",
                            title=f"Cross-file lifecycle dropper chain: {hook} -> {target_path}",
                            description=(
                                f"package.json '{hook}' hook executes PR helper '{target_path}', which performs "
                                "outbound network, process execution, or environment/credential access during installation."
                            ),
                            severity=Severity.CRITICAL,
                            file_path=pkg_path,
                            line_start=line_no,
                            confidence=0.95,
                            snippet=f'"{hook}": "{cmd}" -> calls {target_path}',
                            artifact_sha256=compute_sha256(pkg_content + "\n" + target_content),
                            source_engine="correlation",
                        )
                    )
        return correlated

    def _normalize_finding(
        self,
        scan_id: str,
        raw: FindingBase,
        artifact_sha256: Optional[str] = None,
    ) -> FindingResponse:
        fp_str = f"{raw.file_path}:{raw.line_start or 1}:{raw.rule_id}"
        fingerprint = hashlib.sha256(fp_str.encode("utf-8")).hexdigest()
        f_id = f"fnd_{hashlib.sha256(f'{scan_id}:{fingerprint}'.encode('utf-8')).hexdigest()[:8]}"

        rule_meta = resolve_rule_definition(raw.rule_id)
        ev_id = raw.evidence_id or build_deterministic_evidence_id(
            raw.rule_id, raw.file_path, raw.line_start, engine=rule_meta.engine
        )

        evidence = raw.evidence
        if evidence is None:
            evidence = FindingEvidence(
                evidence_id=ev_id,
                source_engine=rule_meta.engine,
                rule_id=raw.rule_id,
                rule_version=raw.rule_version or rule_meta.version,
                category=raw.category or rule_meta.category,
                cwe=raw.cwe or rule_meta.cwe,
                file_path=raw.file_path,
                line_start=raw.line_start,
                line_end=raw.line_end or raw.line_start,
                artifact_sha256=artifact_sha256,
                rationale=raw.description,
            )

        return FindingResponse(
            id=f_id,
            scan_id=scan_id,
            rule_id=raw.rule_id,
            rule_version=raw.rule_version or rule_meta.version,
            category=raw.category or rule_meta.category,
            cwe=raw.cwe or rule_meta.cwe,
            title=raw.title,
            description=raw.description,
            severity=raw.severity,
            confidence=raw.confidence,
            file_path=raw.file_path,
            line_start=raw.line_start,
            line_end=raw.line_end,
            evidence_id=ev_id,
            evidence=evidence,
            recommendation=raw.recommendation,
            fingerprint=fingerprint,
            created_at=datetime.now(timezone.utc),
        )

    def _generate_barqai_summary(
        self,
        files: Dict[str, str],
        findings: List[FindingResponse],
        verdict: Verdict,
    ) -> ScanSummary:
        file_names = list(files.keys())
        what_changed = f"Modified {len(file_names)} file(s): {', '.join(file_names[:3])}"
        if len(file_names) > 3:
            what_changed += f" and {len(file_names) - 3} more."

        if not findings:
            return ScanSummary(
                what_changed=what_changed,
                evidence_observed=["No security anomalies or high-risk patterns detected across scanned files."],
                why_it_matters="All evaluated files satisfied the configured security baseline.",
                recommended_actions=["Proceed with standard code review."],
            )

        evidence = [f.title for f in findings[:4]]
        recomms = [f.recommendation for f in findings if f.recommendation][:3]

        if verdict == Verdict.BLOCKED:
            why_it_matters = (
                "Critical malicious execution patterns or severe CI/CD vulnerabilities detected. "
                "Merging this PR poses an immediate security compromise risk."
            )
        elif verdict == Verdict.REVIEW_REQUIRED:
            why_it_matters = (
                "Suspicious lifecycle hooks, potential dependency typosquats, or workflow permission issues "
                "require explicit human security review before merging."
            )
        else:
            why_it_matters = "Minor findings detected. Review recommendations to ensure code quality."

        return ScanSummary(
            what_changed=what_changed,
            evidence_observed=evidence,
            why_it_matters=why_it_matters,
            recommended_actions=recomms or ["Review flagged diff lines before approval."],
        )


orchestrator = ScanOrchestrator()
