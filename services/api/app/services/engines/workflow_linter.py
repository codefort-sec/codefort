"""Workflow Linter Engine: Safely parses GitHub Actions YAML to detect CI/CD and fork-PR risks."""

from __future__ import annotations

import re
from typing import Any, List, Optional
import yaml
from app.schemas.common import Severity
from app.schemas.finding import FindingBase
from app.services.rules import build_finding, compute_sha256

# Untrusted attacker-controlled context expressions in pull requests / comments
UNTRUSTED_GITHUB_EXPRESSIONS = [
    r"\$\{\{\s*github\.event\.issue\.title\s*\}\}",
    r"\$\{\{\s*github\.event\.issue\.body\s*\}\}",
    r"\$\{\{\s*github\.event\.pull_request\.title\s*\}\}",
    r"\$\{\{\s*github\.event\.pull_request\.body\s*\}\}",
    r"\$\{\{\s*github\.event\.pull_request\.head\.ref\s*\}\}",
    r"\$\{\{\s*github\.event\.pull_request\.head\.label\s*\}\}",
    r"\$\{\{\s*github\.event\.pull_request\.user\.login\s*\}\}",
    r"\$\{\{\s*github\.event\.comment\.body\s*\}\}",
    r"\$\{\{\s*github\.event\.review\.body\s*\}\}",
    r"\$\{\{\s*github\.event\.discussion\.(?:title|body)\s*\}\}",
    r"\$\{\{\s*github\.event\.workflow_run\.head_branch\s*\}\}",
    r"\$\{\{\s*github\.event\.commits\[.*\]\.message\s*\}\}",
    r"\$\{\{\s*github\.head_ref\s*\}\}",
]


class WorkflowLinter:
    """AST-based GitHub Actions linter targeting privilege escalation, pwnrequest, and fork CI/CD attacks."""

    def __init__(self):
        self.version = "2.0.0"

    def scan_file(self, file_path: str, content: str) -> List[FindingBase]:
        findings: List[FindingBase] = []
        if not content:
            return findings

        if not (".github/workflows/" in file_path and file_path.endswith((".yml", ".yaml"))):
            return findings

        artifact_sha = compute_sha256(content)
        lines = content.splitlines()

        try:
            parsed = yaml.safe_load(content)
        except Exception:
            # Fail-open parser bypass guard: analyze raw lines if YAML has shell colons / quirks
            return self._scan_unparsed_fallback(file_path, content, lines, artifact_sha)

        if not isinstance(parsed, dict):
            return findings

        triggers = parsed.get("on") or parsed.get(True)  # yaml parses bare 'on' as True
        has_prt = self._has_trigger(triggers, "pull_request_target")
        has_wf_run = self._has_trigger(triggers, "workflow_run")
        has_pr_trigger = has_prt or self._has_trigger(triggers, "pull_request") or self._has_trigger(triggers, "issue_comment")

        # 1. Fork Pwnrequest: pull_request_target with untrusted PR head/merge ref checkout
        if has_prt and re.search(
            r"(?:pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/\$\{\{.*?merge)",
            content,
        ):
            line_no = self._find_line(lines, "pull_request_target")
            findings.append(
                build_finding(
                    rule_id="gha.trigger.pull_request_target_checkout",
                    title="Dangerous 'pull_request_target' trigger with PR head checkout",
                    description=(
                        "The workflow runs with write permissions/secrets via 'pull_request_target' "
                        "while checking out untrusted code from the pull request head."
                    ),
                    severity=Severity.CRITICAL,
                    file_path=file_path,
                    line_start=line_no,
                    recommendation=(
                        "Switch trigger to standard 'pull_request', or avoid checking out "
                        "the untrusted head branch in a privileged workflow."
                    ),
                    confidence=0.98,
                    snippet=self._line_at(lines, line_no),
                    artifact_sha256=artifact_sha,
                    source_engine="workflow_linter",
                )
            )

        # 2. Privileged workflow_run artifact / head execution
        if has_wf_run and (
            "actions/download-artifact" in content
            or "workflow_run.head_sha" in content
            or "workflow_run.head_branch" in content
        ):
            if re.search(r"\brun\s*:", content):
                line_no = self._find_line(lines, "workflow_run")
                findings.append(
                    build_finding(
                        rule_id="gha.trigger.workflow_run_untrusted",
                        title="Privileged 'workflow_run' consumes untrusted PR artifacts or head refs",
                        description=(
                            "Executing downloaded artifacts or head refs from a triggering PR inside 'workflow_run' "
                            "can compromise repository secrets and release tokens."
                        ),
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line_start=line_no,
                        confidence=0.95,
                        snippet=self._line_at(lines, line_no),
                        artifact_sha256=artifact_sha,
                        source_engine="workflow_linter",
                    )
                )

        # 3. Excessive top-level permissions: write-all OR write scopes on pull_request_target
        top_perms = parsed.get("permissions")
        if self._is_excessive_permissions(top_perms, privileged_pr=has_prt):
            target_key = "write-all" if top_perms == "write-all" else "permissions"
            line_no = self._find_line(lines, target_key)
            findings.append(
                build_finding(
                    rule_id="gha.permissions.write_all",
                    title="Excessive permissions: 'write-all' or elevated write scopes granted to GITHUB_TOKEN",
                    description="The workflow grants excessive write permissions to GITHUB_TOKEN.",
                    severity=Severity.CRITICAL if has_prt else Severity.HIGH,
                    file_path=file_path,
                    line_start=line_no,
                    recommendation="Apply principle of least privilege. Specify only contents: read unless strictly needed.",
                    confidence=0.95,
                    snippet=self._line_at(lines, line_no),
                    artifact_sha256=artifact_sha,
                    source_engine="workflow_linter",
                )
            )

        # 4. Inspect jobs & steps
        jobs = parsed.get("jobs", {})
        if isinstance(jobs, dict):
            for _job_name, job_data in jobs.items():
                if not isinstance(job_data, dict):
                    continue

                # Job-level permissions check
                job_perms = job_data.get("permissions")
                if self._is_excessive_permissions(job_perms, privileged_pr=has_prt):
                    target_key = "write-all" if job_perms == "write-all" else "permissions"
                    line_no = self._find_line(lines, target_key)
                    findings.append(
                        build_finding(
                            rule_id="gha.permissions.write_all",
                            title="Excessive job-level permissions granted to GITHUB_TOKEN",
                            description="A workflow job grants broad write scopes to GITHUB_TOKEN.",
                            severity=Severity.CRITICAL if has_prt else Severity.HIGH,
                            file_path=file_path,
                            line_start=line_no,
                            confidence=0.95,
                            snippet=self._line_at(lines, line_no),
                            artifact_sha256=artifact_sha,
                            source_engine="workflow_linter",
                        )
                    )

                # Persistent self-hosted runner reachable from untrusted PR triggers
                runs_on = job_data.get("runs-on")
                if has_pr_trigger and self._uses_self_hosted(runs_on):
                    line_no = self._find_line(lines, "self-hosted")
                    findings.append(
                        build_finding(
                            rule_id="gha.runner.self_hosted_pr",
                            title="Self-hosted runner exposed to untrusted pull request triggers",
                            description="Fork pull requests executing on persistent self-hosted runners risk host compromise and lateral secret theft.",
                            severity=Severity.HIGH,
                            file_path=file_path,
                            line_start=line_no,
                            confidence=0.94,
                            snippet=self._line_at(lines, line_no),
                            artifact_sha256=artifact_sha,
                            source_engine="workflow_linter",
                        )
                    )

                steps = job_data.get("steps", [])
                if not isinstance(steps, list):
                    continue

                for step in steps:
                    if not isinstance(step, dict):
                        continue

                    # Inline expression injection in run: OR actions/github-script script:
                    script_blobs: List[str] = []
                    if isinstance(step.get("run"), str):
                        script_blobs.append(step["run"])
                    step_with = step.get("with")
                    if isinstance(step_with, dict) and isinstance(step_with.get("script"), str):
                        script_blobs.append(step_with["script"])

                    for blob in script_blobs:
                        for expr in UNTRUSTED_GITHUB_EXPRESSIONS:
                            if re.search(expr, blob):
                                line_no = self._find_regex_line(lines, expr)
                                findings.append(
                                    build_finding(
                                        rule_id="gha.injection.inline_expression",
                                        title="Untrusted context expression directly interpolated in 'run' script",
                                        description=(
                                            "Attacker-controlled PR or issue fields are directly evaluated in a shell or script step. "
                                            "An attacker can craft payload characters in the title/body to execute arbitrary code in CI."
                                        ),
                                        severity=Severity.CRITICAL,
                                        file_path=file_path,
                                        line_start=line_no,
                                        recommendation="Pass the value through environment variables (env:) instead of inline expressions.",
                                        confidence=0.96,
                                        snippet=self._line_at(lines, line_no),
                                        artifact_sha256=artifact_sha,
                                        source_engine="workflow_linter",
                                    )
                                )
                                break

                    # Unpinned third-party action advisory
                    uses = step.get("uses")
                    if uses and isinstance(uses, str) and not uses.startswith("./"):
                        if not re.search(r"@[a-f0-9]{40}$", uses) and not uses.startswith("actions/"):
                            line_no = self._find_line(lines, uses)
                            findings.append(
                                build_finding(
                                    rule_id="gha.pinning.unpinned_action",
                                    title=f"Third-party action '{uses}' is not pinned to a full commit SHA",
                                    description="Using mutable tags (e.g., @v1 or @master) leaves the pipeline vulnerable to upstream tag tampering.",
                                    severity=Severity.LOW,
                                    file_path=file_path,
                                    line_start=line_no,
                                    recommendation="Pin the action to an immutable 40-character commit SHA.",
                                    confidence=0.85,
                                    snippet=self._line_at(lines, line_no),
                                    artifact_sha256=artifact_sha,
                                    source_engine="workflow_linter",
                                )
                            )

        return findings

    def _scan_unparsed_fallback(
        self,
        file_path: str,
        content: str,
        lines: List[str],
        artifact_sha: str,
    ) -> List[FindingBase]:
        """Fallback line-level workflow scanner preventing YAML scanner errors from hiding exploits."""
        findings: List[FindingBase] = []
        has_prt = bool(re.search(r"\bpull_request_target\b", content))
        if has_prt and re.search(r"pull_request\.head\.(?:sha|ref)|github\.head_ref", content):
            line_no = self._find_line(lines, "pull_request_target")
            findings.append(
                build_finding(
                    rule_id="gha.trigger.pull_request_target_checkout",
                    title="Dangerous 'pull_request_target' trigger with PR head checkout",
                    description="Privileged pull_request_target checks out untrusted PR head refs.",
                    severity=Severity.CRITICAL,
                    file_path=file_path,
                    line_start=line_no,
                    confidence=0.95,
                    snippet=self._line_at(lines, line_no),
                    artifact_sha256=artifact_sha,
                    source_engine="workflow_linter",
                )
            )

        if re.search(r"permissions\s*:\s*write-all", content):
            line_no = self._find_line(lines, "write-all")
            findings.append(
                build_finding(
                    rule_id="gha.permissions.write_all",
                    title="Excessive permissions: 'write-all' granted to GITHUB_TOKEN",
                    description="The workflow grants full write permissions to GITHUB_TOKEN.",
                    severity=Severity.HIGH,
                    file_path=file_path,
                    line_start=line_no,
                    confidence=0.94,
                    snippet=self._line_at(lines, line_no),
                    artifact_sha256=artifact_sha,
                    source_engine="workflow_linter",
                )
            )

        for idx, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            # Only flag inline expression inside run/script lines, NOT safe env: mapping lines
            if re.match(r"^(?:-\s+)?run\s*:", stripped) or "script:" in stripped:
                for expr in UNTRUSTED_GITHUB_EXPRESSIONS:
                    if re.search(expr, line):
                        findings.append(
                            build_finding(
                                rule_id="gha.injection.inline_expression",
                                title="Untrusted context expression directly interpolated in 'run' script",
                                description="Attacker-controlled PR/issue expression interpolated directly inside workflow run step.",
                                severity=Severity.CRITICAL,
                                file_path=file_path,
                                line_start=idx,
                                confidence=0.95,
                                snippet=line.strip(),
                                artifact_sha256=artifact_sha,
                                source_engine="workflow_linter",
                            )
                        )
                        break

        return findings

    def _has_trigger(self, triggers: Any, name: str) -> bool:
        if isinstance(triggers, str):
            return triggers == name
        if isinstance(triggers, list):
            return name in triggers
        if isinstance(triggers, dict):
            return name in triggers
        return False

    def _uses_self_hosted(self, runs_on: Any) -> bool:
        if isinstance(runs_on, str):
            return "self-hosted" in runs_on.lower()
        if isinstance(runs_on, list):
            return any("self-hosted" in str(item).lower() for item in runs_on)
        return False

    def _is_excessive_permissions(self, perms: Any, privileged_pr: bool = False) -> bool:
        if perms == "write-all":
            return True
        if privileged_pr and isinstance(perms, dict):
            return any(
                perms.get(scope) == "write"
                for scope in ("contents", "id-token", "actions", "security-events", "packages")
            )
        if isinstance(perms, dict) and perms.get("id-token") == "write" and perms.get("contents") == "write":
            return True
        return False

    def _find_line(self, lines: List[str], target: str) -> int:
        for idx, line in enumerate(lines, start=1):
            if target in line:
                return idx
        return 1

    def _find_regex_line(self, lines: List[str], pattern: str) -> int:
        for idx, line in enumerate(lines, start=1):
            if re.search(pattern, line):
                return idx
        return 1

    def _line_at(self, lines: List[str], line_no: int) -> Optional[str]:
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1].strip()
        return None
