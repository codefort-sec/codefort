"""Thread-safe SQLite persistence store for reproducible scans, policies, exceptions, feedback, and audit trails."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import tempfile
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from app.schemas.finding import FindingResponse
from app.schemas.policy import (
    FindingFeedbackCreate,
    FindingFeedbackRecord,
    PolicyConfig,
    PolicyExceptionCreate,
    PolicyExceptionRecord,
)
from app.schemas.repository import RepositoryResponse
from app.schemas.scan import ScanResponse
from app.services.policy import merge_org_and_repo_policy

logger = logging.getLogger("codefort.persistence")


def _default_db_path() -> str:
    env_path = os.environ.get("CODEFORT_DB_PATH")
    if env_path:
        return env_path

    candidate = Path(__file__).resolve().parent.parent.parent / "data" / "codefort.db"
    try:
        candidate.parent.mkdir(parents=True, exist_ok=True)
        probe = candidate.parent / ".write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return str(candidate)
    except Exception:
        fallback = Path(tempfile.gettempdir()) / "codefort" / "codefort.db"
        fallback.parent.mkdir(parents=True, exist_ok=True)
        return str(fallback)


class CodeFortStore:
    """ACID SQLite persistence store replacing volatile in-memory state across restarts."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or _default_db_path()
        self._lock = threading.RLock()
        self._init_schema()

    def reconfigure(self, db_path: str) -> None:
        """Rebinds store to a new SQLite file (used by tests for clean isolation)."""
        with self._lock:
            self.db_path = db_path
            self._init_schema()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
        except sqlite3.DatabaseError:
            pass
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS organization_policies (
                    org_login TEXT PRIMARY KEY,
                    policy_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS repository_policies (
                    workspace_id TEXT NOT NULL,
                    full_name TEXT NOT NULL,
                    repo_json TEXT NOT NULL,
                    policy_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (workspace_id, full_name)
                );

                CREATE TABLE IF NOT EXISTS policy_exceptions (
                    id TEXT PRIMARY KEY,
                    scope_type TEXT NOT NULL,
                    scope_target TEXT NOT NULL,
                    rule_id TEXT,
                    fingerprint TEXT,
                    file_path TEXT,
                    reason TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    expires_at TEXT,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    repository TEXT NOT NULL,
                    pull_request INTEGER NOT NULL,
                    head_sha TEXT,
                    status TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score INTEGER,
                    inputs_sha256 TEXT,
                    scan_json TEXT NOT NULL,
                    files_json TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scans_repo_pr ON scans(repository, pull_request, created_at);

                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    finding_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);

                CREATE TABLE IF NOT EXISTS finding_feedback (
                    id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL,
                    scan_id TEXT,
                    rule_id TEXT,
                    label TEXT NOT NULL,
                    comment TEXT,
                    submitted_by TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS webhook_deliveries (
                    delivery_id TEXT PRIMARY KEY,
                    event_name TEXT NOT NULL,
                    action TEXT,
                    repository TEXT,
                    status TEXT NOT NULL,
                    received_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    id TEXT PRIMARY KEY,
                    actor TEXT NOT NULL,
                    organization TEXT,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT,
                    metadata_json TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )

    # ------------------------------------------------------------------
    # Audit Trail
    # ------------------------------------------------------------------
    def record_audit_event(
        self,
        *,
        action: str,
        resource_type: str,
        resource_id: Optional[str] = None,
        actor: str = "system",
        organization: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        event = {
            "id": f"aud_{uuid.uuid4().hex[:12]}",
            "actor": actor,
            "organization": organization,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "metadata": metadata or {},
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (id, actor, organization, action, resource_type, resource_id, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["id"],
                    actor,
                    organization,
                    action,
                    resource_type,
                    resource_id,
                    json.dumps(metadata or {}),
                    event["created_at"],
                ),
            )
        return event

    def list_audit_events(
        self,
        organization: Optional[str] = None,
        resource_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM audit_events WHERE 1=1"
        params: List[Any] = []
        if organization:
            query += " AND LOWER(organization) = LOWER(?)"
            params.append(organization)
        if resource_id:
            query += " AND resource_id = ?"
            params.append(resource_id)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        with self._lock, self._conn() as conn:
            rows = conn.execute(query, params).fetchall()
        return [
            {
                "id": r["id"],
                "actor": r["actor"],
                "organization": r["organization"],
                "action": r["action"],
                "resource_type": r["resource_type"],
                "resource_id": r["resource_id"],
                "metadata": json.loads(r["metadata_json"] or "{}"),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Organization & Repository Policies
    # ------------------------------------------------------------------
    def get_org_policy(self, org_login: str) -> Dict[str, Any]:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT policy_json FROM organization_policies WHERE LOWER(org_login) = LOWER(?)",
                (org_login,),
            ).fetchone()
        if not row:
            return PolicyConfig().model_dump()
        return merge_org_and_repo_policy(json.loads(row["policy_json"])).model_dump()

    def save_org_policy(self, org_login: str, policy: Dict[str, Any], actor: str = "admin") -> Dict[str, Any]:
        validated = merge_org_and_repo_policy(policy).model_dump()
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO organization_policies (org_login, policy_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(org_login) DO UPDATE SET policy_json = excluded.policy_json, updated_at = excluded.updated_at
                """,
                (org_login, json.dumps(validated), now_iso),
            )
        self.record_audit_event(
            action="organization.policy.updated",
            resource_type="organization_policy",
            resource_id=org_login,
            actor=actor,
            organization=org_login,
            metadata={"policy": validated},
        )
        return validated

    def save_repo(self, workspace_id: str, repo: RepositoryResponse, actor: str = "workspace") -> RepositoryResponse:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO repository_policies (workspace_id, full_name, repo_json, policy_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(workspace_id, full_name) DO UPDATE SET
                    repo_json = excluded.repo_json,
                    policy_json = excluded.policy_json,
                    updated_at = excluded.updated_at
                """,
                (
                    workspace_id,
                    repo.full_name.lower(),
                    repo.model_dump_json(),
                    json.dumps(repo.policy or {}),
                    now_iso,
                ),
            )
        self.record_audit_event(
            action="repository.saved",
            resource_type="repository",
            resource_id=repo.full_name,
            actor=actor,
            organization=repo.owner_login,
            metadata={"workspace_id": workspace_id, "policy": repo.policy or {}},
        )
        return repo

    def get_repo(self, workspace_id: str, full_name: str) -> Optional[RepositoryResponse]:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT repo_json FROM repository_policies WHERE workspace_id = ? AND full_name = ?",
                (workspace_id, full_name.lower()),
            ).fetchone()
        if not row:
            return None
        return RepositoryResponse.model_validate_json(row["repo_json"])

    def list_repos(self, workspace_id: str) -> List[RepositoryResponse]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT repo_json FROM repository_policies WHERE workspace_id = ? ORDER BY updated_at ASC",
                (workspace_id,),
            ).fetchall()
        return [RepositoryResponse.model_validate_json(r["repo_json"]) for r in rows]

    def delete_repo(self, workspace_id: str, repo_key: str) -> Optional[RepositoryResponse]:
        repos = self.list_repos(workspace_id)
        match = next(
            (r for r in repos if r.id == repo_key or r.full_name.lower() == repo_key.lower()),
            None,
        )
        if not match:
            return None
        with self._lock, self._conn() as conn:
            conn.execute(
                "DELETE FROM repository_policies WHERE workspace_id = ? AND full_name = ?",
                (workspace_id, match.full_name.lower()),
            )
        match.is_connected = False
        return match

    def get_effective_policy(
        self,
        owner: str,
        repo_full_name: str,
        workspace_id: str = "default",
    ) -> PolicyConfig:
        org_policy = self.get_org_policy(owner)
        repo_obj = self.get_repo(workspace_id, repo_full_name)
        repo_policy = repo_obj.policy if repo_obj and repo_obj.policy else None
        return merge_org_and_repo_policy(org_policy, repo_policy)

    # ------------------------------------------------------------------
    # Policy Exceptions / Waivers
    # ------------------------------------------------------------------
    def create_exception(self, req: PolicyExceptionCreate) -> PolicyExceptionRecord:
        now = datetime.now(timezone.utc)
        rec = PolicyExceptionRecord(
            id=f"exc_{uuid.uuid4().hex[:10]}",
            active=True,
            created_at=now,
            **req.model_dump(),
        )
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO policy_exceptions (
                    id, scope_type, scope_target, rule_id, fingerprint, file_path,
                    reason, created_by, expires_at, active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.id,
                    rec.scope_type,
                    rec.scope_target.lower(),
                    rec.rule_id,
                    rec.fingerprint,
                    rec.file_path,
                    rec.reason,
                    rec.created_by,
                    rec.expires_at.isoformat() if rec.expires_at else None,
                    1,
                    rec.created_at.isoformat(),
                ),
            )
        org = req.scope_target.split("/")[0] if "/" in req.scope_target else req.scope_target
        self.record_audit_event(
            action="policy.exception.created",
            resource_type="policy_exception",
            resource_id=rec.id,
            actor=req.created_by,
            organization=org,
            metadata=rec.model_dump(mode="json"),
        )
        return rec

    def _row_to_exception(self, row: sqlite3.Row) -> PolicyExceptionRecord:
        return PolicyExceptionRecord(
            id=row["id"],
            scope_type=row["scope_type"],
            scope_target=row["scope_target"],
            rule_id=row["rule_id"],
            fingerprint=row["fingerprint"],
            file_path=row["file_path"],
            reason=row["reason"],
            created_by=row["created_by"],
            expires_at=datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None,
            active=bool(row["active"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    def list_exceptions(
        self,
        scope_target: Optional[str] = None,
        active_only: bool = True,
    ) -> List[PolicyExceptionRecord]:
        query = "SELECT * FROM policy_exceptions WHERE 1=1"
        params: List[Any] = []
        if active_only:
            query += " AND active = 1"
        if scope_target:
            query += " AND LOWER(scope_target) = LOWER(?)"
            params.append(scope_target)
        query += " ORDER BY created_at DESC"
        with self._lock, self._conn() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_exception(r) for r in rows]

    def get_applicable_exceptions(self, owner: str, repo_full_name: str) -> List[PolicyExceptionRecord]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM policy_exceptions
                WHERE active = 1 AND (
                    (scope_type = 'organization' AND LOWER(scope_target) = LOWER(?))
                    OR (scope_type = 'repository' AND LOWER(scope_target) = LOWER(?))
                )
                ORDER BY created_at DESC
                """,
                (owner, repo_full_name),
            ).fetchall()
        return [self._row_to_exception(r) for r in rows]

    def revoke_exception(self, exception_id: str, actor: str = "admin") -> bool:
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                "UPDATE policy_exceptions SET active = 0 WHERE id = ?",
                (exception_id,),
            )
            changed = cur.rowcount > 0
        if changed:
            self.record_audit_event(
                action="policy.exception.revoked",
                resource_type="policy_exception",
                resource_id=exception_id,
                actor=actor,
            )
        return changed

    # ------------------------------------------------------------------
    # Scans, Findings & Reproducibility
    # ------------------------------------------------------------------
    def save_scan(
        self,
        scan: ScanResponse,
        findings: List[FindingResponse],
        files: Optional[Dict[str, str]] = None,
        actor: str = "scanner",
    ) -> None:
        scan_copy = scan.model_copy(update={"findings": list(findings)})
        created_iso = (scan.created_at or datetime.now(timezone.utc)).isoformat()
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    id, repository, pull_request, head_sha, status, verdict, risk_score,
                    inputs_sha256, scan_json, files_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    verdict = excluded.verdict,
                    risk_score = excluded.risk_score,
                    inputs_sha256 = excluded.inputs_sha256,
                    scan_json = excluded.scan_json,
                    files_json = COALESCE(excluded.files_json, scans.files_json)
                """,
                (
                    scan.id,
                    scan.repository,
                    scan.pull_request,
                    scan.head_sha,
                    scan.status.value,
                    scan.verdict.value,
                    scan.risk_score,
                    scan.inputs_sha256,
                    scan_copy.model_dump_json(),
                    json.dumps(files) if files is not None else None,
                    created_iso,
                ),
            )
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan.id,))
            for f in findings:
                conn.execute(
                    """
                    INSERT INTO findings (id, scan_id, rule_id, severity, fingerprint, finding_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f.id,
                        scan.id,
                        f.rule_id,
                        f.severity.value,
                        f.fingerprint,
                        f.model_dump_json(),
                        f.created_at.isoformat(),
                    ),
                )

        org = scan.repository.split("/")[0] if "/" in scan.repository else None
        self.record_audit_event(
            action="scan.decision.recorded",
            resource_type="scan",
            resource_id=scan.id,
            actor=actor,
            organization=org,
            metadata={
                "repository": scan.repository,
                "pull_request": scan.pull_request,
                "verdict": scan.verdict.value,
                "risk_score": scan.risk_score,
                "scoring_version": scan.scoring_version,
                "ruleset_version": scan.ruleset_version,
                "inputs_sha256": scan.inputs_sha256,
                "exceptions_applied": scan.exceptions_applied,
            },
        )

    def get_scan(self, scan_id: str) -> Optional[ScanResponse]:
        with self._lock, self._conn() as conn:
            row = conn.execute("SELECT scan_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        return ScanResponse.model_validate_json(row["scan_json"])

    def get_scan_findings(self, scan_id: str) -> List[FindingResponse]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT finding_json FROM findings WHERE scan_id = ? ORDER BY rowid ASC",
                (scan_id,),
            ).fetchall()
        return [FindingResponse.model_validate_json(r["finding_json"]) for r in rows]

    def get_scan_files(self, scan_id: str) -> Optional[Dict[str, str]]:
        with self._lock, self._conn() as conn:
            row = conn.execute("SELECT files_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row or not row["files_json"]:
            return None
        return json.loads(row["files_json"])

    def get_latest_scan_for_pr(self, repository: str, pr_number: int) -> Optional[ScanResponse]:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                """
                SELECT scan_json FROM scans
                WHERE LOWER(repository) = LOWER(?) AND pull_request = ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (repository, pr_number),
            ).fetchone()
        if not row:
            return None
        return ScanResponse.model_validate_json(row["scan_json"])

    def list_scans(self, repository: Optional[str] = None, limit: int = 50) -> List[ScanResponse]:
        query = "SELECT scan_json FROM scans WHERE 1=1"
        params: List[Any] = []
        if repository:
            query += " AND LOWER(repository) = LOWER(?)"
            params.append(repository)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self._lock, self._conn() as conn:
            rows = conn.execute(query, params).fetchall()
        return [ScanResponse.model_validate_json(r["scan_json"]) for r in rows]

    # ------------------------------------------------------------------
    # False-Positive & Precision Feedback Loop
    # ------------------------------------------------------------------
    def record_feedback(self, finding_id: str, body: FindingFeedbackCreate) -> FindingFeedbackRecord:
        now = datetime.now(timezone.utc)
        resolved_rule = body.rule_id
        resolved_scan = body.scan_id
        if not resolved_rule or not resolved_scan:
            with self._lock, self._conn() as conn:
                row = conn.execute(
                    "SELECT scan_id, rule_id FROM findings WHERE id = ?",
                    (finding_id,),
                ).fetchone()
            if row:
                resolved_scan = resolved_scan or row["scan_id"]
                resolved_rule = resolved_rule or row["rule_id"]

        rec = FindingFeedbackRecord(
            id=f"fb_{uuid.uuid4().hex[:10]}",
            finding_id=finding_id,
            scan_id=resolved_scan,
            rule_id=resolved_rule,
            label=body.label,
            comment=body.comment,
            submitted_by=body.submitted_by,
            created_at=now,
        )
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO finding_feedback (id, finding_id, scan_id, rule_id, label, comment, submitted_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.id,
                    rec.finding_id,
                    rec.scan_id,
                    rec.rule_id,
                    rec.label,
                    rec.comment,
                    rec.submitted_by,
                    rec.created_at.isoformat(),
                ),
            )
        self.record_audit_event(
            action="finding.feedback.recorded",
            resource_type="finding_feedback",
            resource_id=rec.id,
            actor=body.submitted_by,
            metadata=rec.model_dump(mode="json"),
        )
        return rec

    def list_feedback(
        self,
        rule_id: Optional[str] = None,
        label: Optional[str] = None,
        limit: int = 100,
    ) -> List[FindingFeedbackRecord]:
        query = "SELECT * FROM finding_feedback WHERE 1=1"
        params: List[Any] = []
        if rule_id:
            query += " AND rule_id = ?"
            params.append(rule_id)
        if label:
            query += " AND label = ?"
            params.append(label)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self._lock, self._conn() as conn:
            rows = conn.execute(query, params).fetchall()
        return [
            FindingFeedbackRecord(
                id=r["id"],
                finding_id=r["finding_id"],
                scan_id=r["scan_id"],
                rule_id=r["rule_id"],
                label=r["label"],
                comment=r["comment"],
                submitted_by=r["submitted_by"],
                created_at=datetime.fromisoformat(r["created_at"]),
            )
            for r in rows
        ]

    def get_feedback_summary(self) -> Dict[str, Any]:
        records = self.list_feedback(limit=1000)
        total = len(records)
        fp = sum(1 for r in records if r.label == "FALSE_POSITIVE")
        tp = sum(1 for r in records if r.label == "TRUE_POSITIVE")
        benign_ctx = sum(1 for r in records if r.label == "BENIGN_CONTEXT")

        by_rule: Dict[str, Dict[str, int]] = {}
        for r in records:
            key = r.rule_id or "unknown"
            bucket = by_rule.setdefault(key, {"total": 0, "false_positives": 0, "true_positives": 0})
            bucket["total"] += 1
            if r.label in ("FALSE_POSITIVE", "BENIGN_CONTEXT"):
                bucket["false_positives"] += 1
            elif r.label == "TRUE_POSITIVE":
                bucket["true_positives"] += 1

        precision = round((tp / (tp + fp + benign_ctx)), 4) if (tp + fp + benign_ctx) > 0 else 1.0
        return {
            "total_feedback": total,
            "true_positives": tp,
            "false_positives": fp,
            "benign_context": benign_ctx,
            "observed_precision": precision,
            "by_rule": by_rule,
        }

    # ------------------------------------------------------------------
    # Persistent Webhook Delivery Deduplication
    # ------------------------------------------------------------------
    def has_webhook_delivery(self, delivery_id: str) -> bool:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM webhook_deliveries WHERE delivery_id = ?",
                (delivery_id,),
            ).fetchone()
        return row is not None

    def record_webhook_delivery(
        self,
        delivery_id: str,
        event_name: str,
        action: Optional[str] = None,
        repository: Optional[str] = None,
        status: str = "PROCESSED",
    ) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO webhook_deliveries (delivery_id, event_name, action, repository, status, received_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    delivery_id,
                    event_name,
                    action,
                    repository,
                    status,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

    def clear_webhook_deliveries(self) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("DELETE FROM webhook_deliveries")


persistent_store = CodeFortStore()
