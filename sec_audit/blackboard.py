"""SQLite-backed structured blackboard for defensive security audit swarms.

Keeps raw findings, asset inventories, semantic coverage ledgers, task assignments,
independent static verification verdicts (`verified`, `needs_validation`, `rejected`),
vulnerability vs. hardening taxonomy, and additive resume state outside chat history
so coordinator and specialist workers stay within tight token budgets.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_FINDING_STATUSES = ("candidate", "verified", "needs_validation", "rejected")
VALID_FINDING_KINDS = ("vulnerability", "hardening_note")
VALID_VERIFICATION_TIERS = ("", "static_verified", "runtime_reproduced")
VALID_WORKER_ROLES = ("auditor", "verifier", "coordinator")
VALID_TASK_STATUSES = ("pending", "in_progress", "done", "skipped")
VALID_COVERAGE_STATUSES = (
    "pending",
    "audited",
    "not_applicable",
    "deferred",
    "stale_needs_revalidation",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _finding_fingerprint(
    file_path: str, start_line: int, cwe_id: str, category: str
) -> str:
    normalized = f"{file_path.strip()}:{int(start_line)}:{cwe_id.upper().strip()}:{category.lower().strip()}"
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def compute_file_sha256(path: Path) -> str:
    """Compute a deterministic SHA-256 hex digest of a local file."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


@dataclass(frozen=True)
class AuditRun:
    run_id: str
    target_dir: str
    created_at: str
    status: str


class AuditBlackboard:
    """Thread/process-safe SQLite blackboard for multi-agent static audits."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.audit_log_path = self.db_path.parent / "audit_log.jsonl"
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_runs (
                    run_id TEXT PRIMARY KEY,
                    target_dir TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active'
                );

                CREATE TABLE IF NOT EXISTS assets (
                    asset_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL REFERENCES audit_runs(run_id) ON DELETE CASCADE,
                    asset_type TEXT NOT NULL,
                    path TEXT NOT NULL,
                    language TEXT NOT NULL DEFAULT '',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    discovered_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(run_id, asset_type, path)
                );

                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT NOT NULL,
                    run_id TEXT NOT NULL REFERENCES audit_runs(run_id) ON DELETE CASCADE,
                    domain TEXT NOT NULL,
                    title TEXT NOT NULL,
                    owner TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending',
                    scope_files_json TEXT NOT NULL DEFAULT '[]',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, task_id)
                );

                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT NOT NULL,
                    run_id TEXT NOT NULL REFERENCES audit_runs(run_id) ON DELETE CASCADE,
                    fingerprint TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    cwe_id TEXT NOT NULL,
                    owasp_ref TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL,
                    finding_kind TEXT NOT NULL DEFAULT 'vulnerability',
                    file_path TEXT NOT NULL,
                    start_line INTEGER NOT NULL,
                    end_line INTEGER NOT NULL,
                    evidence_snippet TEXT NOT NULL,
                    analysis TEXT NOT NULL,
                    remediation TEXT NOT NULL,
                    semgrep_pattern TEXT NOT NULL DEFAULT '',
                    author_worker TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'candidate',
                    verifier_worker TEXT NOT NULL DEFAULT '',
                    verification_rationale TEXT NOT NULL DEFAULT '',
                    verification_tier TEXT NOT NULL DEFAULT '',
                    preconditions TEXT NOT NULL DEFAULT '',
                    mitigated_paths TEXT NOT NULL DEFAULT '',
                    existing_test_refs TEXT NOT NULL DEFAULT '',
                    unresolved_question TEXT NOT NULL DEFAULT '',
                    reachability_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    verified_at TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (run_id, finding_id),
                    UNIQUE(run_id, fingerprint),
                    CHECK (
                        status = 'candidate'
                        OR (
                            TRIM(verifier_worker) != ''
                            AND LOWER(TRIM(verifier_worker)) != LOWER(TRIM(author_worker))
                        )
                    )
                );

                CREATE TABLE IF NOT EXISTS workers (
                    run_id TEXT NOT NULL REFERENCES audit_runs(run_id) ON DELETE CASCADE,
                    worker_name TEXT NOT NULL COLLATE NOCASE,
                    role TEXT NOT NULL CHECK (role IN ('auditor', 'verifier', 'coordinator')),
                    model TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, worker_name)
                );

                CREATE TRIGGER IF NOT EXISTS trg_findings_sod_insert
                BEFORE INSERT ON findings
                WHEN NEW.status != 'candidate'
                  AND (
                      TRIM(NEW.verifier_worker) = ''
                      OR LOWER(TRIM(NEW.verifier_worker)) = LOWER(TRIM(NEW.author_worker))
                  )
                BEGIN
                    SELECT RAISE(ABORT, 'Separation-of-duties violation: verifier_worker must be non-empty and differ from author_worker');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_findings_sod_update
                BEFORE UPDATE ON findings
                WHEN NEW.status != 'candidate'
                  AND (
                      TRIM(NEW.verifier_worker) = ''
                      OR LOWER(TRIM(NEW.verifier_worker)) = LOWER(TRIM(NEW.author_worker))
                  )
                BEGIN
                    SELECT RAISE(ABORT, 'Separation-of-duties violation: verifier_worker must be non-empty and differ from author_worker');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_findings_role_author_insert
                BEFORE INSERT ON findings
                WHEN EXISTS (
                    SELECT 1 FROM workers w
                    WHERE w.run_id = NEW.run_id
                      AND LOWER(TRIM(w.worker_name)) = LOWER(TRIM(NEW.author_worker))
                      AND w.role = 'verifier'
                )
                BEGIN
                    SELECT RAISE(ABORT, 'Role violation: worker registered as verifier cannot author findings');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_findings_role_verify_insert
                BEFORE INSERT ON findings
                WHEN NEW.status != 'candidate'
                  AND EXISTS (
                      SELECT 1 FROM workers w
                      WHERE w.run_id = NEW.run_id
                        AND LOWER(TRIM(w.worker_name)) = LOWER(TRIM(NEW.verifier_worker))
                        AND w.role = 'auditor'
                  )
                BEGIN
                    SELECT RAISE(ABORT, 'Role violation: worker registered as auditor cannot verify findings');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_findings_role_verify_update
                BEFORE UPDATE ON findings
                WHEN NEW.status != 'candidate'
                  AND EXISTS (
                      SELECT 1 FROM workers w
                      WHERE w.run_id = NEW.run_id
                        AND LOWER(TRIM(w.worker_name)) = LOWER(TRIM(NEW.verifier_worker))
                        AND w.role = 'auditor'
                  )
                BEGIN
                    SELECT RAISE(ABORT, 'Role violation: worker registered as auditor cannot verify findings');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_workers_immutable_role
                BEFORE UPDATE ON workers
                WHEN OLD.role != NEW.role
                BEGIN
                    SELECT RAISE(ABORT, 'Role violation: worker role is immutable once registered for a run');
                END;

                CREATE TABLE IF NOT EXISTS coverage_ledger (
                    run_id TEXT NOT NULL REFERENCES audit_runs(run_id) ON DELETE CASCADE,
                    unit_id TEXT NOT NULL,
                    unit_type TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    label TEXT NOT NULL,
                    files_json TEXT NOT NULL DEFAULT '[]',
                    file_hashes_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'pending',
                    owner TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, unit_id)
                );
                """
            )
            # Backward-compatible migrations for existing SQLite blackboards
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(findings)").fetchall()
            }
            if "reachability_json" not in cols:
                conn.execute(
                    "ALTER TABLE findings ADD COLUMN reachability_json TEXT NOT NULL DEFAULT '{}'"
                )
            if "finding_kind" not in cols:
                conn.execute(
                    "ALTER TABLE findings ADD COLUMN finding_kind TEXT NOT NULL DEFAULT 'vulnerability'"
                )
            if "unresolved_question" not in cols:
                conn.execute(
                    "ALTER TABLE findings ADD COLUMN unresolved_question TEXT NOT NULL DEFAULT ''"
                )
            for col_name in ("verification_tier", "preconditions", "mitigated_paths", "existing_test_refs"):
                if col_name not in cols:
                    conn.execute(
                        f"ALTER TABLE findings ADD COLUMN {col_name} TEXT NOT NULL DEFAULT ''"
                    )

    def _log_event(self, event: str, payload: dict[str, Any]) -> None:
        entry = {"ts": _utc_now(), "event": event, **payload}
        with self.audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")

    def create_run(self, target_dir: str | Path, run_id: str | None = None) -> AuditRun:
        resolved = str(Path(target_dir).resolve())
        rid = run_id or f"run-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
        created = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO audit_runs (run_id, target_dir, created_at, status)
                VALUES (?, ?, ?, 'active')
                """,
                (rid, resolved, created),
            )
        self._log_event("run_created", {"run_id": rid, "target_dir": resolved})
        return AuditRun(run_id=rid, target_dir=resolved, created_at=created, status="active")

    def get_latest_run(self) -> AuditRun | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT run_id, target_dir, created_at, status FROM audit_runs ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return AuditRun(
            run_id=row["run_id"],
            target_dir=row["target_dir"],
            created_at=row["created_at"],
            status=row["status"],
        )

    def register_worker(
        self,
        run_id: str,
        worker_name: str,
        role: str,
        model: str = "",
    ) -> dict[str, Any]:
        """Register a worker's immutable role (`auditor`, `verifier`, or `coordinator`) for a run."""
        name = worker_name.strip()
        if not name:
            raise ValueError("worker_name is required")
        norm_role = role.lower().strip()
        if norm_role not in VALID_WORKER_ROLES:
            raise ValueError(
                f"Invalid worker role '{role}'. Expected one of {VALID_WORKER_ROLES}."
            )
        norm_model = (model or "").strip()
        created = _utc_now()
        with self._connect() as conn:
            existing = conn.execute(
                """
                SELECT worker_name, role, model, created_at
                FROM workers
                WHERE run_id = ? AND LOWER(TRIM(worker_name)) = LOWER(TRIM(?))
                """,
                (run_id, name),
            ).fetchone()
            if existing:
                if existing["role"] != norm_role:
                    raise PermissionError(
                        f"Role violation: worker '{name}' is already registered as '{existing['role']}' "
                        f"in run '{run_id}' and cannot change role to '{norm_role}'."
                    )
                if norm_model and norm_model != existing["model"]:
                    conn.execute(
                        """
                        UPDATE workers
                        SET model = ?
                        WHERE run_id = ? AND LOWER(TRIM(worker_name)) = LOWER(TRIM(?))
                        """,
                        (norm_model, run_id, name),
                    )
                row = conn.execute(
                    """
                    SELECT run_id, worker_name, role, model, created_at
                    FROM workers
                    WHERE run_id = ? AND LOWER(TRIM(worker_name)) = LOWER(TRIM(?))
                    """,
                    (run_id, name),
                ).fetchone()
            else:
                conn.execute(
                    """
                    INSERT INTO workers (run_id, worker_name, role, model, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (run_id, name, norm_role, norm_model, created),
                )
                row = conn.execute(
                    """
                    SELECT run_id, worker_name, role, model, created_at
                    FROM workers
                    WHERE run_id = ? AND LOWER(TRIM(worker_name)) = LOWER(TRIM(?))
                    """,
                    (run_id, name),
                ).fetchone()

        self._log_event(
            "worker_registered",
            {"run_id": run_id, "worker_name": name, "role": norm_role, "model": norm_model},
        )
        return dict(row)

    def list_workers(
        self, run_id: str, role: str | None = None
    ) -> list[dict[str, Any]]:
        """List registered workers and their roles for `run_id`."""
        query = "SELECT run_id, worker_name, role, model, created_at FROM workers WHERE run_id = ?"
        params: list[Any] = [run_id]
        if role:
            norm_role = role.lower().strip()
            if norm_role not in VALID_WORKER_ROLES:
                raise ValueError(
                    f"Invalid worker role '{role}'. Expected one of {VALID_WORKER_ROLES}."
                )
            query += " AND role = ?"
            params.append(norm_role)
        query += " ORDER BY role, worker_name"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def get_worker_role(self, run_id: str, worker_name: str) -> str | None:
        """Return the registered role for `worker_name` in `run_id`, or None if unregistered."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT role FROM workers
                WHERE run_id = ? AND LOWER(TRIM(worker_name)) = LOWER(TRIM(?))
                """,
                (run_id, worker_name),
            ).fetchone()
        return str(row["role"]) if row else None

    def upsert_asset(
        self,
        run_id: str,
        asset_type: str,
        path: str,
        discovered_by: str,
        language: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        meta_str = json.dumps(metadata or {}, sort_keys=True)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO assets (run_id, asset_type, path, language, metadata_json, discovered_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, asset_type, path) DO UPDATE SET
                    language = excluded.language,
                    metadata_json = excluded.metadata_json,
                    discovered_by = excluded.discovered_by
                """,
                (run_id, asset_type, path, language, meta_str, discovered_by, _utc_now()),
            )

    def list_assets(self, run_id: str, asset_type: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT asset_type, path, language, metadata_json, discovered_by FROM assets WHERE run_id = ?"
        params: list[Any] = [run_id]
        if asset_type:
            query += " AND asset_type = ?"
            params.append(asset_type)
        query += " ORDER BY asset_type, path"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [
            {
                "asset_type": r["asset_type"],
                "path": r["path"],
                "language": r["language"],
                "metadata": json.loads(r["metadata_json"]),
                "discovered_by": r["discovered_by"],
            }
            for r in rows
        ]

    def upsert_task(
        self,
        run_id: str,
        task_id: str,
        domain: str,
        title: str,
        owner: str = "",
        status: str = "pending",
        scope_files: list[str] | None = None,
    ) -> None:
        if status not in VALID_TASK_STATUSES:
            raise ValueError(f"Invalid task status '{status}'. Expected one of {VALID_TASK_STATUSES}.")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tasks (task_id, run_id, domain, title, owner, status, scope_files_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, task_id) DO UPDATE SET
                    domain = excluded.domain,
                    title = excluded.title,
                    owner = excluded.owner,
                    status = excluded.status,
                    scope_files_json = excluded.scope_files_json,
                    updated_at = excluded.updated_at
                """,
                (
                    task_id,
                    run_id,
                    domain,
                    title,
                    owner,
                    status,
                    json.dumps(scope_files or []),
                    _utc_now(),
                ),
            )
        self._log_event("task_upserted", {"run_id": run_id, "task_id": task_id, "owner": owner, "status": status})

    def upsert_coverage_unit(
        self,
        run_id: str,
        unit_id: str,
        *,
        unit_type: str,
        domain: str,
        label: str,
        files: list[str] | None = None,
        file_hashes: dict[str, str] | None = None,
        status: str = "pending",
        owner: str = "",
        notes: str = "",
    ) -> None:
        """Create or update an audit coverage ledger unit (file group, route, or trust boundary)."""
        norm_status = status.lower().strip()
        if norm_status not in VALID_COVERAGE_STATUSES:
            raise ValueError(
                f"Invalid coverage status '{status}'. Expected one of {VALID_COVERAGE_STATUSES}."
            )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO coverage_ledger (
                    run_id, unit_id, unit_type, domain, label,
                    files_json, file_hashes_json, status, owner, notes, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, unit_id) DO UPDATE SET
                    unit_type = excluded.unit_type,
                    domain = excluded.domain,
                    label = excluded.label,
                    files_json = excluded.files_json,
                    file_hashes_json = excluded.file_hashes_json,
                    status = excluded.status,
                    owner = excluded.owner,
                    notes = excluded.notes,
                    updated_at = excluded.updated_at
                """,
                (
                    run_id,
                    unit_id.strip(),
                    unit_type.strip(),
                    domain.strip(),
                    label.strip(),
                    json.dumps(sorted(files or [])),
                    json.dumps(file_hashes or {}, sort_keys=True),
                    norm_status,
                    owner.strip(),
                    notes.strip(),
                    _utc_now(),
                ),
            )
        self._log_event(
            "coverage_unit_upserted",
            {
                "run_id": run_id,
                "unit_id": unit_id.strip(),
                "domain": domain.strip(),
                "status": norm_status,
                "owner": owner.strip(),
            },
        )

    def update_coverage_unit(
        self,
        run_id: str,
        unit_id: str,
        *,
        status: str,
        owner: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        """Update status, owner, and notes for an existing coverage ledger unit."""
        norm_status = status.lower().strip()
        if norm_status not in VALID_COVERAGE_STATUSES:
            raise ValueError(
                f"Invalid coverage status '{status}'. Expected one of {VALID_COVERAGE_STATUSES}."
            )
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM coverage_ledger WHERE run_id = ? AND unit_id = ?",
                (run_id, unit_id),
            ).fetchone()
            if not row:
                raise KeyError(f"Coverage unit '{unit_id}' not found in run '{run_id}'.")
            conn.execute(
                """
                UPDATE coverage_ledger
                SET status = ?, owner = ?, notes = ?, updated_at = ?
                WHERE run_id = ? AND unit_id = ?
                """,
                (
                    norm_status,
                    owner.strip() or row["owner"],
                    notes.strip() or row["notes"],
                    _utc_now(),
                    run_id,
                    unit_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM coverage_ledger WHERE run_id = ? AND unit_id = ?",
                (run_id, unit_id),
            ).fetchone()
        self._log_event(
            "coverage_unit_updated",
            {"run_id": run_id, "unit_id": unit_id, "status": norm_status, "owner": owner.strip()},
        )
        return self._coverage_row_to_dict(updated)

    @staticmethod
    def _coverage_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "run_id": row["run_id"],
            "unit_id": row["unit_id"],
            "unit_type": row["unit_type"],
            "domain": row["domain"],
            "label": row["label"],
            "files": json.loads(row["files_json"]),
            "file_hashes": json.loads(row["file_hashes_json"]),
            "status": row["status"],
            "owner": row["owner"],
            "notes": row["notes"],
            "updated_at": row["updated_at"],
        }

    def list_coverage_units(
        self,
        run_id: str,
        *,
        domain: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM coverage_ledger WHERE run_id = ?"
        params: list[Any] = [run_id]
        if domain:
            query += " AND domain = ?"
            params.append(domain)
        if status:
            if status not in VALID_COVERAGE_STATUSES:
                raise ValueError(f"Invalid coverage status '{status}'.")
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY domain, unit_id"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._coverage_row_to_dict(r) for r in rows]

    def resume_from_run(
        self,
        new_run_id: str,
        prev_run_id: str,
        target_dir: str | Path,
    ) -> dict[str, Any]:
        """Carry forward unchanged coverage units and finalized verdicts from a prior run.

        Files whose SHA-256 changed since `prev_run_id` are marked for revalidation
        (`stale_needs_revalidation` in coverage ledger; prior findings on those files
        are NOT blindly carried over).
        """
        root = Path(target_dir).resolve()
        prev_assets = self.list_assets(prev_run_id)
        prev_hashes: dict[str, str] = {}
        for a in prev_assets:
            sha = (a.get("metadata") or {}).get("sha256")
            if isinstance(sha, str) and sha:
                prev_hashes[a["path"]] = sha

        def _file_unchanged(rel_path: str, expected_hash: str | None = None) -> bool:
            ref_hash = expected_hash if expected_hash is not None else prev_hashes.get(rel_path)
            if not ref_hash:
                return False
            disk_file = (root / rel_path).resolve()
            if not disk_file.is_file():
                return False
            return compute_file_sha256(disk_file) == ref_hash

        # 1. Reconcile coverage ledger units against prior run
        prev_units = {u["unit_id"]: u for u in self.list_coverage_units(prev_run_id)}
        current_units = self.list_coverage_units(new_run_id)
        carried_units = 0
        stale_units = 0
        revalidation_files: set[str] = set()

        for cur in current_units:
            prev = prev_units.get(cur["unit_id"])
            if not prev:
                continue
            if prev["status"] not in ("audited", "not_applicable"):
                continue
            prev_f_hashes = prev.get("file_hashes") or {}
            cur_f_hashes = cur.get("file_hashes") or {}
            if prev_f_hashes and prev_f_hashes == cur_f_hashes:
                self.update_coverage_unit(
                    new_run_id,
                    cur["unit_id"],
                    status=prev["status"],
                    owner=prev["owner"],
                    notes=f"Carried forward from {prev_run_id} (all file hashes unchanged). {prev['notes']}".strip(),
                )
                carried_units += 1
            else:
                changed = [
                    f for f in set(prev_f_hashes) | set(cur_f_hashes)
                    if prev_f_hashes.get(f) != cur_f_hashes.get(f)
                ]
                revalidation_files.update(changed)
                self.update_coverage_unit(
                    new_run_id,
                    cur["unit_id"],
                    status="stale_needs_revalidation",
                    owner="",
                    notes=f"Stale relative to {prev_run_id}; changed files: {', '.join(sorted(changed)[:5])}",
                )
                stale_units += 1

        # 2. Carry forward finalized verdicts (`verified`, `needs_validation`, `rejected`) on unchanged files
        prev_findings = self.list_findings(prev_run_id)
        carried_findings = 0
        skipped_changed_findings = 0

        with self._connect() as conn:
            for pf in prev_findings:
                if pf["status"] == "candidate":
                    continue
                rel = pf["file_path"]
                if not _file_unchanged(rel):
                    revalidation_files.add(rel)
                    skipped_changed_findings += 1
                    continue

                exists = conn.execute(
                    "SELECT finding_id FROM findings WHERE run_id = ? AND fingerprint = ?",
                    (new_run_id, pf["fingerprint"]),
                ).fetchone()
                if exists:
                    continue

                count = conn.execute(
                    "SELECT COUNT(*) AS c FROM findings WHERE run_id = ?", (new_run_id,)
                ).fetchone()["c"]
                new_fid = f"F-{count + 1:03d}"
                carried_note = (
                    f"[Carried from {prev_run_id}:{pf['finding_id']} on unchanged file] "
                    f"{pf['verification_rationale']}"
                ).strip()
                conn.execute(
                    """
                    INSERT INTO findings (
                        finding_id, run_id, fingerprint, title, category, cwe_id, owasp_ref,
                        severity, finding_kind, file_path, start_line, end_line, evidence_snippet,
                        analysis, remediation, semgrep_pattern, author_worker, status,
                        verifier_worker, verification_rationale, verification_tier,
                        preconditions, mitigated_paths, existing_test_refs,
                        unresolved_question, reachability_json, created_at, verified_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        new_fid,
                        new_run_id,
                        pf["fingerprint"],
                        pf["title"],
                        pf["category"],
                        pf["cwe_id"],
                        pf["owasp_ref"],
                        pf["severity"],
                        pf.get("finding_kind") or "vulnerability",
                        pf["file_path"],
                        pf["start_line"],
                        pf["end_line"],
                        pf["evidence_snippet"],
                        pf["analysis"],
                        pf["remediation"],
                        pf["semgrep_pattern"],
                        pf["author_worker"],
                        pf["status"],
                        pf["verifier_worker"],
                        carried_note,
                        pf.get("verification_tier") or "",
                        pf.get("preconditions") or "",
                        pf.get("mitigated_paths") or "",
                        pf.get("existing_test_refs") or "",
                        pf.get("unresolved_question") or "",
                        pf.get("reachability_json") or "{}",
                        _utc_now(),
                        pf["verified_at"],
                    ),
                )
                carried_findings += 1

        stats = {
            "resumed_from": prev_run_id,
            "carried_coverage_units": carried_units,
            "stale_coverage_units": stale_units,
            "carried_findings": carried_findings,
            "skipped_changed_findings": skipped_changed_findings,
            "revalidation_files": sorted(revalidation_files),
        }
        self._log_event("run_resumed", {"run_id": new_run_id, **stats})
        return stats

    def add_finding(
        self,
        run_id: str,
        *,
        title: str,
        category: str,
        cwe_id: str,
        severity: str,
        file_path: str,
        start_line: int,
        end_line: int | None = None,
        evidence_snippet: str,
        analysis: str,
        remediation: str,
        author_worker: str,
        owasp_ref: str = "",
        semgrep_pattern: str = "",
        reachability: dict[str, Any] | None = None,
        finding_kind: str = "vulnerability",
    ) -> tuple[str, bool]:
        """Insert a candidate static finding; deduplicates by fingerprint.

        Returns (finding_id, created_new).
        """
        sev = severity.lower().strip()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity '{severity}'. Expected one of {VALID_SEVERITIES}.")
        kind = finding_kind.lower().strip()
        if kind not in VALID_FINDING_KINDS:
            raise ValueError(
                f"Invalid finding_kind '{finding_kind}'. Expected one of {VALID_FINDING_KINDS}."
            )
        s_line = max(1, int(start_line))
        e_line = max(s_line, int(end_line) if end_line is not None else s_line)
        fp = _finding_fingerprint(file_path, s_line, cwe_id, category)
        reach_str = json.dumps(reachability or {}, sort_keys=True)

        with self._connect() as conn:
            author_role_row = conn.execute(
                """
                SELECT role FROM workers
                WHERE run_id = ? AND LOWER(TRIM(worker_name)) = LOWER(TRIM(?))
                """,
                (run_id, author_worker),
            ).fetchone()
            if author_role_row and author_role_row["role"] == "verifier":
                raise PermissionError(
                    f"Role violation: worker '{author_worker}' is registered as 'verifier' "
                    "and cannot author candidate findings."
                )

            existing = conn.execute(
                "SELECT finding_id FROM findings WHERE run_id = ? AND fingerprint = ?",
                (run_id, fp),
            ).fetchone()
            if existing:
                return existing["finding_id"], False

            count = conn.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE run_id = ?", (run_id,)
            ).fetchone()["c"]
            finding_id = f"F-{count + 1:03d}"
            conn.execute(
                """
                INSERT INTO findings (
                    finding_id, run_id, fingerprint, title, category, cwe_id, owasp_ref,
                    severity, finding_kind, file_path, start_line, end_line, evidence_snippet,
                    analysis, remediation, semgrep_pattern, author_worker, status,
                    reachability_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate', ?, ?)
                """,
                (
                    finding_id,
                    run_id,
                    fp,
                    title.strip(),
                    category.strip(),
                    cwe_id.upper().strip(),
                    owasp_ref.strip(),
                    sev,
                    kind,
                    file_path.strip(),
                    s_line,
                    e_line,
                    evidence_snippet.strip(),
                    analysis.strip(),
                    remediation.strip(),
                    semgrep_pattern.strip(),
                    author_worker.strip(),
                    reach_str,
                    _utc_now(),
                ),
            )

        self._log_event(
            "finding_added",
            {
                "run_id": run_id,
                "finding_id": finding_id,
                "author_worker": author_worker,
                "cwe_id": cwe_id.upper().strip(),
                "severity": sev,
                "finding_kind": kind,
                "location": f"{file_path}:{s_line}",
            },
        )
        return finding_id, True

    def verify_finding(
        self,
        run_id: str,
        finding_id: str,
        *,
        verdict: str,
        verifier_worker: str,
        rationale: str,
        severity_override: str | None = None,
        remediation_override: str | None = None,
        finding_kind_override: str | None = None,
        unresolved_question: str | None = None,
        verification_tier: str | None = None,
        preconditions: str | None = None,
        mitigated_paths: str | None = None,
        existing_test_refs: str | None = None,
    ) -> dict[str, Any]:
        """Independently verify, defer (`needs_validation`), or reject a candidate finding.

        Enforces:
          1. Separation of duties: `verifier_worker` MUST differ from `author_worker`.
          2. Epistemic discipline: `needs_validation` findings carry `severity='unassigned'`
             (no blocking severity until resolved) and record an `unresolved_question`.
          3. Verification depth metadata: `verification_tier` (`static_verified` |
             `runtime_reproduced`), `preconditions`, `mitigated_paths`, and `existing_test_refs`.
        """
        norm_verdict = verdict.lower().strip()
        if norm_verdict not in ("verified", "needs_validation", "rejected"):
            raise ValueError("verdict must be 'verified', 'needs_validation', or 'rejected'")
        if not verifier_worker.strip():
            raise ValueError("verifier_worker is required")

        norm_tier = (verification_tier or "").lower().strip()
        if norm_tier not in VALID_VERIFICATION_TIERS:
            raise ValueError(
                f"Invalid verification_tier '{verification_tier}'. Expected one of {VALID_VERIFICATION_TIERS}."
            )
        if norm_verdict == "verified" and not norm_tier:
            norm_tier = "static_verified"
        elif norm_verdict != "verified":
            norm_tier = ""

        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE run_id = ? AND finding_id = ?",
                (run_id, finding_id),
            ).fetchone()
            if not row:
                raise KeyError(f"Finding '{finding_id}' not found in run '{run_id}'.")

            if row["author_worker"].strip().lower() == verifier_worker.strip().lower():
                raise PermissionError(
                    f"Separation-of-duties violation: worker '{verifier_worker}' authored '{finding_id}' "
                    "and cannot independently verify its own finding."
                )

            verifier_role_row = conn.execute(
                """
                SELECT role FROM workers
                WHERE run_id = ? AND LOWER(TRIM(worker_name)) = LOWER(TRIM(?))
                """,
                (run_id, verifier_worker),
            ).fetchone()
            if verifier_role_row and verifier_role_row["role"] == "auditor":
                raise PermissionError(
                    f"Role violation: worker '{verifier_worker}' is registered as 'auditor' "
                    "and cannot independently verify findings."
                )

            new_kind = row["finding_kind"] or "vulnerability"
            if finding_kind_override:
                cand_kind = finding_kind_override.lower().strip()
                if cand_kind not in VALID_FINDING_KINDS:
                    raise ValueError(
                        f"Invalid finding_kind_override '{finding_kind_override}'. Expected one of {VALID_FINDING_KINDS}."
                    )
                new_kind = cand_kind

            if norm_verdict == "needs_validation":
                # Strict rule: unresolved findings receive no blocking severity until cleared
                new_sev = "unassigned"
                new_question = (unresolved_question or "").strip() or rationale.strip()
            else:
                new_sev = row["severity"]
                if new_sev == "unassigned":
                    new_sev = "medium"
                if severity_override:
                    cand_sev = severity_override.lower().strip()
                    if cand_sev not in VALID_SEVERITIES:
                        raise ValueError(f"Invalid severity_override '{severity_override}'.")
                    new_sev = cand_sev
                new_question = ""

            new_rem = remediation_override.strip() if remediation_override else row["remediation"]
            new_precond = preconditions.strip() if preconditions is not None else (row["preconditions"] or "")
            new_mitigated = mitigated_paths.strip() if mitigated_paths is not None else (row["mitigated_paths"] or "")
            new_test_refs = existing_test_refs.strip() if existing_test_refs is not None else (row["existing_test_refs"] or "")
            verified_ts = _utc_now()

            conn.execute(
                """
                UPDATE findings
                SET status = ?,
                    severity = ?,
                    finding_kind = ?,
                    remediation = ?,
                    verifier_worker = ?,
                    verification_rationale = ?,
                    verification_tier = ?,
                    preconditions = ?,
                    mitigated_paths = ?,
                    existing_test_refs = ?,
                    unresolved_question = ?,
                    verified_at = ?
                WHERE run_id = ? AND finding_id = ?
                """,
                (
                    norm_verdict,
                    new_sev,
                    new_kind,
                    new_rem,
                    verifier_worker.strip(),
                    rationale.strip(),
                    norm_tier,
                    new_precond,
                    new_mitigated,
                    new_test_refs,
                    new_question,
                    verified_ts,
                    run_id,
                    finding_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM findings WHERE run_id = ? AND finding_id = ?",
                (run_id, finding_id),
            ).fetchone()

        self._log_event(
            "finding_verified",
            {
                "run_id": run_id,
                "finding_id": finding_id,
                "verdict": norm_verdict,
                "verifier_worker": verifier_worker.strip(),
                "severity": new_sev,
                "finding_kind": new_kind,
                "verification_tier": norm_tier,
            },
        )
        return dict(updated)

    def list_findings(
        self, run_id: str, status: str | None = None
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM findings WHERE run_id = ?"
        params: list[Any] = [run_id]
        if status:
            if status not in VALID_FINDING_STATUSES:
                raise ValueError(f"Invalid status '{status}'.")
            query += " AND status = ?"
            params.append(status)
        query += """
            ORDER BY
                CASE severity
                    WHEN 'critical' THEN 1
                    WHEN 'high' THEN 2
                    WHEN 'medium' THEN 3
                    WHEN 'low' THEN 4
                    WHEN 'info' THEN 5
                    ELSE 6
                END,
                finding_id ASC
        """
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def summary(self, run_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            run_row = conn.execute(
                "SELECT run_id, target_dir, created_at, status FROM audit_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if not run_row:
                raise KeyError(f"Unknown run_id '{run_id}'.")

            asset_counts = {
                r["asset_type"]: r["c"]
                for r in conn.execute(
                    "SELECT asset_type, COUNT(*) AS c FROM assets WHERE run_id = ? GROUP BY asset_type",
                    (run_id,),
                ).fetchall()
            }
            status_counts = {
                r["status"]: r["c"]
                for r in conn.execute(
                    "SELECT status, COUNT(*) AS c FROM findings WHERE run_id = ? GROUP BY status",
                    (run_id,),
                ).fetchall()
            }
            verified_by_sev = {
                r["severity"]: r["c"]
                for r in conn.execute(
                    """
                    SELECT severity, COUNT(*) AS c
                    FROM findings
                    WHERE run_id = ? AND status = 'verified'
                    GROUP BY severity
                    """,
                    (run_id,),
                ).fetchall()
            }
            verified_by_kind = {
                r["finding_kind"]: r["c"]
                for r in conn.execute(
                    """
                    SELECT finding_kind, COUNT(*) AS c
                    FROM findings
                    WHERE run_id = ? AND status = 'verified'
                    GROUP BY finding_kind
                    """,
                    (run_id,),
                ).fetchall()
            }
            coverage_counts = {
                r["status"]: r["c"]
                for r in conn.execute(
                    "SELECT status, COUNT(*) AS c FROM coverage_ledger WHERE run_id = ? GROUP BY status",
                    (run_id,),
                ).fetchall()
            }
            tasks = [
                dict(r)
                for r in conn.execute(
                    "SELECT task_id, domain, title, owner, status FROM tasks WHERE run_id = ? ORDER BY task_id",
                    (run_id,),
                ).fetchall()
            ]

        total_cov = sum(coverage_counts.values())
        completed_cov = coverage_counts.get("audited", 0) + coverage_counts.get("not_applicable", 0)
        return {
            "run": dict(run_row),
            "assets": asset_counts,
            "findings_by_status": {
                "candidate": status_counts.get("candidate", 0),
                "verified": status_counts.get("verified", 0),
                "needs_validation": status_counts.get("needs_validation", 0),
                "rejected": status_counts.get("rejected", 0),
            },
            "verified_by_severity": {
                sev: verified_by_sev.get(sev, 0) for sev in VALID_SEVERITIES
            },
            "verified_by_kind": {
                kind: verified_by_kind.get(kind, 0) for kind in VALID_FINDING_KINDS
            },
            "coverage_ledger": {
                "total_units": total_cov,
                "completion_pct": round((completed_cov / total_cov) * 100.0, 1) if total_cov else 100.0,
                "by_status": {s: coverage_counts.get(s, 0) for s in VALID_COVERAGE_STATUSES},
            },
            "tasks": tasks,
        }
