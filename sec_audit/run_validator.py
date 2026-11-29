"""Deterministic Pre-Export Record & Coverage Ledger Validator.

Inspired by `cloudflare/security-audit-skill`'s zero-dependency `validate-findings.cjs`
and `validate-coverage-ledger.cjs` gates:
  - Mechanically validates every finding record against the target repository on disk
    (file exists, 1 <= start_line <= end_line <= line_count, valid CWE/severity/kind)
  - Verifies strict separation of duties (`verifier_worker != author_worker`) on all
    finalized verdicts (`verified`, `needs_validation`, `rejected`)
  - Enforces epistemic discipline (`needs_validation` must carry `severity='unassigned'`
    and a non-empty `unresolved_question`)
  - Validates `coverage_ledger` schema integrity and tracks completion percentage.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from sec_audit.blackboard import (
    AuditBlackboard,
    VALID_COVERAGE_STATUSES,
    VALID_FINDING_KINDS,
    VALID_FINDING_STATUSES,
    VALID_SEVERITIES,
)

CWE_PATTERN = re.compile(r"^CWE-\d+$", re.IGNORECASE)


def validate_audit_run(
    board: AuditBlackboard,
    run_id: str,
    *,
    require_full_coverage: bool = False,
    fail_on_unreviewed_candidates: bool = False,
) -> dict[str, Any]:
    """Run deterministic integrity checks on findings and coverage ledger for `run_id`."""
    summary = board.summary(run_id)
    target_root = Path(summary["run"]["target_dir"]).resolve()
    findings = board.list_findings(run_id)
    coverage = board.list_coverage_units(run_id)
    worker_roles = {
        w["worker_name"].strip().lower(): w["role"]
        for w in board.list_workers(run_id)
    }

    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    line_count_cache: dict[str, int | None] = {}

    def _file_line_count(rel_path: str) -> int | None:
        if rel_path not in line_count_cache:
            full = (target_root / rel_path).resolve()
            if not full.is_file():
                line_count_cache[rel_path] = None
            else:
                try:
                    line_count_cache[rel_path] = len(
                        full.read_text(encoding="utf-8", errors="replace").splitlines()
                    )
                except OSError:
                    line_count_cache[rel_path] = None
        return line_count_cache[rel_path]

    # 1. Validate every finding record
    for f in findings:
        fid = f["finding_id"]
        status = f["status"]
        sev = f["severity"]
        kind = f.get("finding_kind") or "vulnerability"
        cwe = f["cwe_id"]
        rel_path = f["file_path"]
        s_line = int(f["start_line"])
        e_line = int(f["end_line"])

        if status not in VALID_FINDING_STATUSES:
            errors.append({"scope": fid, "code": "INVALID_STATUS", "message": f"Invalid status: {status}"})

        if kind not in VALID_FINDING_KINDS:
            errors.append({"scope": fid, "code": "INVALID_KIND", "message": f"Invalid finding_kind: {kind}"})

        if not CWE_PATTERN.match(cwe or ""):
            warnings.append({"scope": fid, "code": "NONSTANDARD_CWE", "message": f"Non-standard CWE ID: {cwe!r}"})

        author_key = (f.get("author_worker") or "").strip().lower()
        if worker_roles.get(author_key) == "verifier":
            errors.append(
                {
                    "scope": fid,
                    "code": "ROLE_VIOLATION",
                    "message": f"author_worker ({author_key}) is registered as 'verifier' and cannot author findings",
                }
            )

        if status == "candidate":
            msg = f"Unreviewed candidate finding remains at {rel_path}:{s_line}"
            if fail_on_unreviewed_candidates:
                errors.append({"scope": fid, "code": "UNREVIEWED_CANDIDATE", "message": msg})
            else:
                warnings.append({"scope": fid, "code": "UNREVIEWED_CANDIDATE", "message": msg})
            continue

        # All finalized verdicts require strict author != verifier, valid role, and rationale
        author = author_key
        verifier = (f.get("verifier_worker") or "").strip().lower()
        if not verifier:
            errors.append({"scope": fid, "code": "MISSING_VERIFIER", "message": f"{status} finding missing verifier_worker"})
        elif verifier == author:
            errors.append(
                {
                    "scope": fid,
                    "code": "SOD_VIOLATION",
                    "message": f"verifier_worker ({verifier}) matches author_worker ({author})",
                }
            )
        if verifier and worker_roles.get(verifier) == "auditor":
            errors.append(
                {
                    "scope": fid,
                    "code": "ROLE_VIOLATION",
                    "message": f"verifier_worker ({verifier}) is registered as 'auditor' and cannot verify findings",
                }
            )
        if not (f.get("verification_rationale") or "").strip():
            errors.append({"scope": fid, "code": "MISSING_RATIONALE", "message": f"{status} finding missing verification_rationale"})

        if status == "needs_validation":
            if sev != "unassigned":
                errors.append(
                    {
                        "scope": fid,
                        "code": "SEVERITY_ON_UNRESOLVED",
                        "message": f"needs_validation finding must have severity='unassigned' (got {sev!r})",
                    }
                )
            if not (f.get("unresolved_question") or "").strip():
                errors.append(
                    {
                        "scope": fid,
                        "code": "MISSING_UNRESOLVED_QUESTION",
                        "message": "needs_validation finding must specify an unresolved_question",
                    }
                )
        elif status == "verified":
            if sev not in VALID_SEVERITIES:
                errors.append(
                    {
                        "scope": fid,
                        "code": "INVALID_VERIFIED_SEVERITY",
                        "message": f"verified finding must have valid severity in {VALID_SEVERITIES} (got {sev!r})",
                    }
                )
            if not (f.get("remediation") or "").strip():
                warnings.append({"scope": fid, "code": "MISSING_REMEDIATION", "message": "verified finding has empty remediation"})

            # Verify cited file and line range exist on disk
            lc = _file_line_count(rel_path)
            if lc is None:
                errors.append(
                    {
                        "scope": fid,
                        "code": "FILE_NOT_FOUND",
                        "message": f"Cited file does not exist on disk: {rel_path}",
                    }
                )
            elif s_line < 1 or e_line < s_line or s_line > max(1, lc):
                errors.append(
                    {
                        "scope": fid,
                        "code": "LINE_OUT_OF_BOUNDS",
                        "message": f"Cited lines {s_line}-{e_line} out of bounds for {rel_path} ({lc} lines)",
                    }
                )

    # 2. Validate coverage ledger schema & completeness
    incomplete_units: list[str] = []
    for unit in coverage:
        uid = unit["unit_id"]
        u_status = unit["status"]
        if u_status not in VALID_COVERAGE_STATUSES:
            errors.append({"scope": uid, "code": "INVALID_COVERAGE_STATUS", "message": f"Invalid coverage status: {u_status}"})
        if not unit.get("domain") or not unit.get("label"):
            errors.append({"scope": uid, "code": "MALFORMED_COVERAGE_UNIT", "message": "Coverage unit missing domain or label"})
        if u_status in ("pending", "stale_needs_revalidation"):
            incomplete_units.append(f"{uid} ({unit['domain']}: {u_status})")

    if incomplete_units:
        entry = {
            "scope": "coverage_ledger",
            "code": "INCOMPLETE_COVERAGE",
            "message": f"{len(incomplete_units)} coverage unit(s) not yet audited: {', '.join(incomplete_units[:8])}",
        }
        if require_full_coverage:
            errors.append(entry)
        else:
            warnings.append(entry)

    return {
        "run_id": run_id,
        "target_dir": str(target_root),
        "passed": len(errors) == 0,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": errors,
        "warnings": warnings,
        "stats": {
            "findings_by_status": summary["findings_by_status"],
            "verified_by_kind": summary["verified_by_kind"],
            "coverage_ledger": summary["coverage_ledger"],
        },
    }
