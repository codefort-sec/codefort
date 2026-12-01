# CodeFort — Product Roadmap

## Priority 1: CodeFort — Build evidence, trust and enforcement

1. Make blocking reliable.
2. Build a serious malicious PR benchmark.
3. Test against real-world attacks and benign code.
4. Measure precision, recall and false-block rates.
5. Validate against Semgrep, GitHub security tools and other established scanners.
6. Find the threats existing tools consistently miss.
7. Get real developers to install it and use it on real repositories.

---

## Phase 1 — Earn trust in one threat category

High-confidence malicious PR detection.

### Focus
- Malicious package lifecycle scripts (`npm.lifecycle.*`, `py.lifecycle.malicious_setup`, cross-file lifecycle chains)
- Obfuscated payloads (`js.obfuscation.eval_base64`, `py.obfuscation.exec_encoded`, Trojan Source Unicode BiDi)
- Dependency compromise (OSV advisories, HTTP/IP tarball hijacks, lockfile poisoning, `99.x` version confusion)
- Typosquats (Levenshtein + Damerau-Levenshtein transposition detection with benign allowlists)
- Dangerous workflow modifications (`write-all`, elevated scopes, inline context interpolation + YAML fallback parser)
- Fork-based CI/CD attacks (`pull_request_target` head checkouts, `workflow_run` artifact execution, `self-hosted` PR runners)
- Secret exfiltration patterns (credential store access, bulk `process.env` / `os.environ` network relays)

### Implemented Controls
- Required GitHub Checks (`POST /repos/{owner}/{repo}/check-runs` with fail-closed `SCAN_ERROR -> failure`)
- Organization-level policies (`GET / PUT / PATCH /api/v1/organizations/{org}/policy` with `locked_fields`)
- Repository-specific policies & risk thresholds (`block_threshold`, `review_threshold`, `block_on_critical`, `review_on_high`)
- Structured, redacted evidence attached to every finding (`FindingEvidence` + deterministic `EVD-*` IDs)
- Reproducible scans (`inputs_sha256`, archived inputs & `policy_snapshot`, `POST /api/v1/scans/{scan_id}/reproduce`)
- Auditable decisions (`GET /api/v1/audit/events` persisted in SQLite store)

---

## Phase 2 — Become trustworthy

Build the things that security teams demand (more critical than adding another LLM):

- Strong precision testing & adversarial evasion suites (`tests/test_trust_and_reproducibility.py`)
- False-positive feedback loop (`POST /api/v1/findings/{id}/feedback`, `GET /api/v1/feedback`)
- False-negative testing & 50-case malicious + benign benchmark corpus (`python -m app.ai.eval_suite --corpus`)
- Historical scan reproducibility (`POST /api/v1/scans/{scan_id}/reproduce`)
- Versioned detection rules (`GET /api/v1/rules`, `RULESET_VERSION`)
- Detailed redacted evidence trails (`redact_sensitive_snippet`, `artifact_sha256`)
- Policy exceptions & timed waivers (`GET / POST / DELETE /api/v1/policies/exceptions`)
- Explainable risk scoring (`ScoreBreakdown` with per-rule contributions & rationale)

---

## Phase 3 — Become difficult to replace

- Repository-wide contextual analysis
- Cross-file attack correlation *(initial cross-file lifecycle hook chain correlation active)*
- Code ownership intelligence
- Dependency provenance analysis
- Historical repository behavior
- Threat intelligence
- Organization-wide policy enforcement *(org defaults & `locked_fields` active)*
- Integration with existing CI/CD infrastructure

---

## Phase 4 — Build a security intelligence moat

Accumulated security intelligence compounding over time:

- Attack pattern datasets
- Real-world malicious PR corpus
- Detection rules refined through feedback
- Benign-versus-malicious contextual data
- Historical threat correlations
- Verified remediation outcomes
- Attack simulations
- Repository-specific risk baselines
