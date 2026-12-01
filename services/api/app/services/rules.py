"""Versioned Detection Rule Catalog and Evidence Utilities for CodeFort.

Defines authoritative rule versions, CWE mappings, Phase 1 categories, scoring
weights, and secret-redaction helpers shared by all scanning engines and the
explainable policy scorer.
"""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING, Dict, List, Optional
from pydantic import BaseModel, Field
from app.schemas.common import Severity

if TYPE_CHECKING:
    from app.schemas.finding import FindingBase


RULESET_VERSION = "2026.12.0"
SCORING_VERSION = "2.0.0"

SEVERITY_BASE_WEIGHTS: Dict[Severity, int] = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 7,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

# Patterns masked before persisting code snippets into evidence trails.
_SECRET_REDACTION_PATTERNS = [
    (re.compile(r"\b(ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{16,})\b"), "<REDACTED_GITHUB_TOKEN>"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"\b(sk-[A-Za-z0-9\-_]{16,}|npm_[A-Za-z0-9]{16,})\b"), "<REDACTED_API_TOKEN>"),
    (re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)"), "<REDACTED_PRIVATE_KEY>"),
]


def redact_sensitive_snippet(snippet: Optional[str], max_length: int = 280) -> Optional[str]:
    """Masks literal credential tokens while keeping malicious syntax visible in evidence."""
    if not snippet:
        return snippet
    sanitized = snippet.strip()
    for pattern, replacement in _SECRET_REDACTION_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    if len(sanitized) > max_length:
        return sanitized[: max_length - 3] + "..."
    return sanitized


def compute_sha256(content: str) -> str:
    """Computes deterministic SHA-256 hex digest for scan artifacts and evidence."""
    return hashlib.sha256((content or "").encode("utf-8", errors="replace")).hexdigest()


def build_deterministic_evidence_id(
    rule_id: str,
    file_path: Optional[str],
    line_start: Optional[int],
    engine: Optional[str] = None,
) -> str:
    """Produces a stable content-addressed evidence identifier for reproducible scans."""
    prefix = "EVD"
    rule_lower = (rule_id or "").lower()
    if rule_lower.startswith(("npm.", "js.", "py.", "script.", "binary.", "secret.")):
        prefix = "STATIC"
    elif rule_lower.startswith("dep."):
        prefix = "DEP"
    elif rule_lower.startswith("gha."):
        prefix = "WORKFLOW"
    elif rule_lower.startswith("sandbox."):
        prefix = "SANDBOX"
    elif rule_lower.startswith("corr.") or (engine == "correlation"):
        prefix = "CORR"

    seed = f"{rule_id}:{file_path or ''}:{line_start or 1}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:6].upper()
    return f"{prefix}-{digest}"


class RuleDefinition(BaseModel):
    """Metadata specification for a versioned CodeFort security detection rule."""

    rule_id: str
    version: str = "1.0.0"
    engine: str
    category: str
    default_severity: Severity
    weight: int = Field(default=7, ge=0, le=100)
    cwe: Optional[str] = None
    title: str
    description: str
    remediation_guidance: str
    enabled: bool = True


RULE_CATALOG: List[RuleDefinition] = [
    RuleDefinition(
        rule_id="npm.lifecycle.malicious_cmd",
        version="2.0.0",
        engine="static_analyzer",
        category="lifecycle_scripts",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-506",
        title="Malicious Command in Package Lifecycle Script",
        description="Detects remote download-and-execute pipes, reverse shells, obfuscated invocations, or credential exfiltration inside npm lifecycle hooks.",
        remediation_guidance="Remove remote execution commands from install hooks; use verified static build scripts only.",
    ),
    RuleDefinition(
        rule_id="npm.lifecycle.preinstall.eval",
        version="1.2.0",
        engine="static_analyzer",
        category="lifecycle_scripts",
        default_severity=Severity.HIGH,
        weight=7,
        cwe="CWE-94",
        title="Inline Dynamic Code Evaluation in Lifecycle Hook",
        description="Flags inline interpreter evaluation (node -e, python -c, sh -c) triggered automatically on dependency installation.",
        remediation_guidance="Move initialization out of lifecycle hooks into audited source modules.",
    ),
    RuleDefinition(
        rule_id="py.lifecycle.malicious_setup",
        version="1.0.0",
        engine="static_analyzer",
        category="lifecycle_scripts",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-506",
        title="Suspicious Command Execution in Python setup.py Lifecycle",
        description="Detects custom setuptools install/develop hooks invoking shell subprocesses or network downloaders during pip install.",
        remediation_guidance="Remove cmdclass install execution overrides and declare pure package metadata in pyproject.toml.",
    ),
    RuleDefinition(
        rule_id="binary.executable.untrusted_artifact",
        version="1.1.0",
        engine="static_analyzer",
        category="obfuscated_payloads",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-506",
        title="Untrusted Compiled Native Binary Committed in PR",
        description="Detects compiled PE, ELF, or Mach-O binaries committed directly to source control instead of built reproducibly in CI.",
        remediation_guidance="Remove native binaries from source revisions and produce signed releases via verifiable builds.",
    ),
    RuleDefinition(
        rule_id="script.dropper.activex_execution",
        version="1.1.0",
        engine="static_analyzer",
        category="obfuscated_payloads",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-506",
        title="Scriptlet / ActiveX / Windows Script Host Dropper",
        description="Detects WScript.Shell, ActiveXObject, or XML scriptlet dropper primitives.",
        remediation_guidance="Remove scriptlet dropper files and rotate potentially exposed runner credentials.",
    ),
    RuleDefinition(
        rule_id="script.dropper.powershell_bypass",
        version="1.1.0",
        engine="static_analyzer",
        category="obfuscated_payloads",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-94",
        title="Obfuscated / Execution-Bypass PowerShell Payload",
        description="Detects PowerShell flags bypassing execution policy (-ep bypass, -enc, -w hidden) commonly used in stagers.",
        remediation_guidance="Remove encoded or bypass PowerShell commands immediately.",
    ),
    RuleDefinition(
        rule_id="js.obfuscation.eval_base64",
        version="2.0.0",
        engine="static_analyzer",
        category="obfuscated_payloads",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-95",
        title="Dynamic Evaluation of Decoded / Obfuscated Payload",
        description="Detects eval/Function/vm sinks consuming base64, hex, atob, or charcode-decoded strings.",
        remediation_guidance="Eliminate dynamic code evaluation of encoded strings.",
    ),
    RuleDefinition(
        rule_id="py.obfuscation.exec_encoded",
        version="1.0.0",
        engine="static_analyzer",
        category="obfuscated_payloads",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-95",
        title="Dynamic Execution of Encoded Python Payload",
        description="Detects exec/eval paired with base64, zlib, codecs rot13, or marshal deserialization.",
        remediation_guidance="Replace obfuscated dynamic execution with transparent, auditable Python code.",
    ),
    RuleDefinition(
        rule_id="obfuscation.unicode.bidi_trojan",
        version="1.0.0",
        engine="static_analyzer",
        category="obfuscated_payloads",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-1007",
        title="Trojan Source BiDi / Hidden Unicode Control Characters",
        description="Detects invisible directional override Unicode codepoints capable of spoofing visual code review.",
        remediation_guidance="Strip all BiDi override characters and inspect surrounding logic cleanly.",
    ),
    RuleDefinition(
        rule_id="js.process.exec",
        version="1.1.0",
        engine="static_analyzer",
        category="lifecycle_scripts",
        default_severity=Severity.MEDIUM,
        weight=4,
        cwe="CWE-78",
        title="Direct Subprocess Execution in Source Code",
        description="Flags child_process exec/spawn invocations for argument injection and shell safety verification.",
        remediation_guidance="Use shell=False / execFile with explicit argument arrays instead of shell strings.",
    ),
    RuleDefinition(
        rule_id="secret.exfiltration.credential_store",
        version="1.0.0",
        engine="static_analyzer",
        category="secret_exfiltration",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-522",
        title="Unauthorized Access to Local Credential Store",
        description="Detects source or build scripts reading SSH keys, AWS credentials, .npmrc, or .pypirc tokens.",
        remediation_guidance="Remove local credential file access from application/build logic.",
    ),
    RuleDefinition(
        rule_id="secret.exfiltration.env_network_sink",
        version="1.0.0",
        engine="static_analyzer",
        category="secret_exfiltration",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-200",
        title="Bulk Environment / Secret Exfiltration Over Network",
        description="Detects bulk environment serialization or secret variables paired with outbound HTTP/socket or untrusted webhook relays.",
        remediation_guidance="Never serialize process environment maps or transmit secrets to external domains.",
    ),
    RuleDefinition(
        rule_id="dep.typosquat",
        version="2.0.0",
        engine="dependency_intel",
        category="typosquats",
        default_severity=Severity.HIGH,
        weight=7,
        cwe="CWE-1395",
        title="Suspected Typosquatted Dependency",
        description="Flags package names with close Levenshtein edit distance to high-value registry libraries.",
        remediation_guidance="Verify package spelling and replace with the verified upstream package name.",
    ),
    RuleDefinition(
        rule_id="dep.cve",
        version="1.1.0",
        engine="dependency_intel",
        category="dependency_compromise",
        default_severity=Severity.HIGH,
        weight=7,
        cwe="CWE-1395",
        title="Known Vulnerable Package Version (OSV)",
        description="Matches declared package versions against Google OSV CVE/GHSA advisory records.",
        remediation_guidance="Upgrade to the patched version specified by the OSV advisory.",
    ),
    RuleDefinition(
        rule_id="dep.supply_chain.untrusted_source",
        version="1.0.0",
        engine="dependency_intel",
        category="dependency_compromise",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-829",
        title="Untrusted or Insecure Dependency Source URL",
        description="Detects unencrypted http:// tarballs, raw IP dependency sources, or unverified extra-index URLs in manifests/lockfiles.",
        remediation_guidance="Pin dependencies to verified HTTPS official registry tarballs with cryptographic integrity hashes.",
    ),
    RuleDefinition(
        rule_id="dep.supply_chain.version_confusion",
        version="1.0.0",
        engine="dependency_intel",
        category="dependency_compromise",
        default_severity=Severity.HIGH,
        weight=7,
        cwe="CWE-1395",
        title="Dependency Confusion Extreme Version Indicator",
        description="Flags suspicious extreme placeholder versions (>=99.0.0) commonly used in namespace hijacking attacks.",
        remediation_guidance="Audit internal package namespaces and scope configurations immediately.",
    ),
    RuleDefinition(
        rule_id="gha.trigger.pull_request_target_checkout",
        version="2.0.0",
        engine="workflow_linter",
        category="fork_cicd_attacks",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-284",
        title="Privileged pull_request_target With Fork Head Checkout",
        description="Detects pwnrequest workflows running with repository secrets/write tokens on untrusted fork PR code.",
        remediation_guidance="Use standard unprivileged 'pull_request' trigger or never checkout PR head SHAs under pull_request_target.",
    ),
    RuleDefinition(
        rule_id="gha.trigger.workflow_run_untrusted",
        version="1.0.0",
        engine="workflow_linter",
        category="fork_cicd_attacks",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-94",
        title="Privileged workflow_run Executing Untrusted Artifacts or Head Code",
        description="Detects privileged follow-on workflows downloading fork artifacts or checking out triggering PR refs prior to execution.",
        remediation_guidance="Do not execute downloaded fork artifacts or head refs in privileged workflow_run jobs.",
    ),
    RuleDefinition(
        rule_id="gha.runner.self_hosted_pr",
        version="1.0.0",
        engine="workflow_linter",
        category="fork_cicd_attacks",
        default_severity=Severity.HIGH,
        weight=7,
        cwe="CWE-269",
        title="Self-Hosted Runner Exposed to Untrusted Pull Requests",
        description="Flags workflows using self-hosted runners on public PR triggers where fork code can persist on runner hosts.",
        remediation_guidance="Use ephemeral GitHub-hosted runners for untrusted pull request triggers.",
    ),
    RuleDefinition(
        rule_id="gha.permissions.write_all",
        version="1.2.0",
        engine="workflow_linter",
        category="dangerous_workflows",
        default_severity=Severity.HIGH,
        weight=7,
        cwe="CWE-250",
        title="Excessive GITHUB_TOKEN Permissions (write-all / elevated scopes)",
        description="Detects workflows requesting broad write-all or risky contents/id-token write tokens unnecessarily.",
        remediation_guidance="Restrict workflow permissions to explicit least-privilege scopes (e.g., contents: read).",
    ),
    RuleDefinition(
        rule_id="gha.injection.inline_expression",
        version="2.0.0",
        engine="workflow_linter",
        category="dangerous_workflows",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-78",
        title="Untrusted GitHub Context Interpolation in Script Step",
        description="Detects direct ${{ github.event... }} interpolation inside shell or github-script steps enabling command injection.",
        remediation_guidance="Bind untrusted expressions to an intermediate env: variable before referencing in scripts.",
    ),
    RuleDefinition(
        rule_id="gha.pinning.unpinned_action",
        version="1.0.0",
        engine="workflow_linter",
        category="dangerous_workflows",
        default_severity=Severity.LOW,
        weight=1,
        cwe="CWE-829",
        title="Third-Party GitHub Action Not Pinned to Commit SHA",
        description="Advises pinning third-party GitHub Actions to an immutable 40-char commit SHA instead of mutable tags.",
        remediation_guidance="Pin third-party actions using full 40-character commit SHAs.",
    ),
    RuleDefinition(
        rule_id="corr.multi_stage",
        version="1.0.0",
        engine="correlation",
        category="secret_exfiltration",
        default_severity=Severity.CRITICAL,
        weight=10,
        cwe="CWE-506",
        title="Cross-File / Multi-Engine Coordinated Attack Chain",
        description="Elevates compounded threat score when independent findings chain together (e.g., credential access + network exfil or lifecycle dropper + typosquat).",
        remediation_guidance="Quarantine PR branch and inspect all correlated files before merge.",
    ),
]

_EXACT_RULE_INDEX: Dict[str, RuleDefinition] = {r.rule_id: r for r in RULE_CATALOG}

_PREFIX_RULE_FALLBACKS = [
    ("npm.lifecycle.", "npm.lifecycle.malicious_cmd"),
    ("npm.exec.", "npm.lifecycle.malicious_cmd"),
    ("py.lifecycle.", "py.lifecycle.malicious_setup"),
    ("dep.typosquat.", "dep.typosquat"),
    ("dep.cve.", "dep.cve"),
    ("dep.supply_chain.", "dep.supply_chain.untrusted_source"),
    ("gha.trigger.pull_request_target", "gha.trigger.pull_request_target_checkout"),
    ("gha.trigger.workflow_run", "gha.trigger.workflow_run_untrusted"),
    ("gha.permissions.", "gha.permissions.write_all"),
    ("gha.injection.", "gha.injection.inline_expression"),
    ("gha.runner.", "gha.runner.self_hosted_pr"),
    ("js.obfuscation.", "js.obfuscation.eval_base64"),
    ("py.obfuscation.", "py.obfuscation.exec_encoded"),
    ("secret.exfiltration.", "secret.exfiltration.env_network_sink"),
    ("js.credential.", "secret.exfiltration.credential_store"),
    ("sandbox.", "corr.multi_stage"),
    ("corr.", "corr.multi_stage"),
]


def resolve_rule_definition(rule_id: str) -> RuleDefinition:
    """Resolves authoritative version, weight, category, and CWE metadata for any rule ID."""
    if rule_id in _EXACT_RULE_INDEX:
        return _EXACT_RULE_INDEX[rule_id]

    lower = (rule_id or "").lower()
    if lower == "npm.lifecycle.preinstall.eval":
        return _EXACT_RULE_INDEX["npm.lifecycle.preinstall.eval"]

    for prefix, canonical_id in _PREFIX_RULE_FALLBACKS:
        if lower.startswith(prefix) and canonical_id in _EXACT_RULE_INDEX:
            base = _EXACT_RULE_INDEX[canonical_id]
            return base.model_copy(update={"rule_id": rule_id})

    return RuleDefinition(
        rule_id=rule_id or "security.audit",
        version="1.0.0",
        engine="static_analyzer",
        category="general",
        default_severity=Severity.MEDIUM,
        weight=4,
        cwe="CWE-693",
        title=rule_id or "Security Finding",
        description="Automated CodeFort security finding.",
        remediation_guidance="Review affected file and remediate before merge.",
    )


def get_rule_catalog(category: Optional[str] = None, engine: Optional[str] = None) -> List[RuleDefinition]:
    """Returns versioned rules optionally filtered by Phase 1 category or engine."""
    results = RULE_CATALOG
    if category:
        results = [r for r in results if r.category == category]
    if engine:
        results = [r for r in results if r.engine == engine]
    return results


def build_finding(
    *,
    rule_id: str,
    title: str,
    description: str,
    severity: Optional[Severity],
    file_path: str,
    line_start: int = 1,
    line_end: Optional[int] = None,
    recommendation: Optional[str] = None,
    confidence: float = 0.9,
    snippet: Optional[str] = None,
    artifact_sha256: Optional[str] = None,
    rationale: Optional[str] = None,
    source_engine: Optional[str] = None,
) -> "FindingBase":
    """Constructs a normalized FindingBase with versioned metadata and bound evidence."""
    from app.schemas.finding import FindingBase, FindingEvidence

    rule_meta = resolve_rule_definition(rule_id)
    effective_severity = severity or rule_meta.default_severity
    engine_name = source_engine or rule_meta.engine
    l_end = line_end or line_start
    ev_id = build_deterministic_evidence_id(rule_id, file_path, line_start, engine=engine_name)
    redacted = redact_sensitive_snippet(snippet)

    evidence = FindingEvidence(
        evidence_id=ev_id,
        source_engine=engine_name,
        rule_id=rule_id,
        rule_version=rule_meta.version,
        category=rule_meta.category,
        cwe=rule_meta.cwe,
        file_path=file_path,
        line_start=line_start,
        line_end=l_end,
        matched_snippet=redacted,
        artifact_sha256=artifact_sha256,
        rationale=rationale or description,
    )

    return FindingBase(
        rule_id=rule_id,
        rule_version=rule_meta.version,
        category=rule_meta.category,
        cwe=rule_meta.cwe,
        title=title,
        description=description,
        severity=effective_severity,
        file_path=file_path,
        line_start=line_start,
        line_end=l_end,
        evidence_id=ev_id,
        evidence=evidence,
        recommendation=recommendation or rule_meta.remediation_guidance,
        confidence=confidence,
    )
