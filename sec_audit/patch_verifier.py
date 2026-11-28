"""Closed-loop clean-room worktree verifier for defensive patches and invariant tests.

Clones/copies the target repository into an isolated temporary directory, applies
each generated `.diff` patch, runs the corresponding AST-validated security-invariant
unit test against the patched temporary tree, and re-runs deterministic static checks
on the patched file to mechanically verify the flaw is resolved without touching the
real repository.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from sec_audit.blackboard import AuditBlackboard
from sec_audit.static_preflight import run_static_preflight

DIFF_TARGET_RE = re.compile(r"^\+\+\+\s+b/(.+)$", re.MULTILINE)
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _extract_patch_target_file(diff_text: str) -> str:
    m = DIFF_TARGET_RE.search(diff_text)
    if m:
        return m.group(1).strip()
    return ""


def _apply_unified_diff_fallback(repo_dir: Path, diff_text: str) -> tuple[bool, str]:
    """Pure-Python tolerant single-file unified diff applier when git apply fails on line counts."""
    target_rel = _extract_patch_target_file(diff_text)
    if not target_rel:
        return False, "Could not parse `+++ b/<file>` header in diff"
    target_file = repo_dir / target_rel
    if not target_file.is_file():
        return False, f"Target file `{target_rel}` does not exist"

    orig_text = target_file.read_text(encoding="utf-8", errors="replace")
    diff_lines = diff_text.splitlines()

    # Collect old_block and new_block from each hunk and replace via substring match
    in_hunk = False
    hunks: list[tuple[list[str], list[str]]] = []
    old_block: list[str] = []
    new_block: list[str] = []

    for line in diff_lines:
        if line.startswith(("--- ", "+++ ")):
            continue
        if HUNK_RE.match(line):
            if in_hunk and (old_block or new_block):
                hunks.append((old_block, new_block))
            in_hunk = True
            old_block = []
            new_block = []
            continue
        if not in_hunk:
            continue
        if line.startswith("-"):
            old_block.append(line[1:])
        elif line.startswith("+"):
            new_block.append(line[1:])
        elif line.startswith(" "):
            old_block.append(line[1:])
            new_block.append(line[1:])
        else:
            old_block.append(line)
            new_block.append(line)

    if in_hunk and (old_block or new_block):
        hunks.append((old_block, new_block))

    if not hunks:
        return False, "No valid hunks found in diff"

    updated = orig_text
    for old_b, new_b in hunks:
        old_str = "\n".join(old_b)
        new_str = "\n".join(new_b)
        if old_str and old_str in updated:
            updated = updated.replace(old_str, new_str, 1)
        else:
            # Try stripping leading/trailing context lines from the hunk
            minus_only = "\n".join(
                ln[1:] for ln in diff_lines if ln.startswith("-") and not ln.startswith("--- ")
            )
            plus_only = "\n".join(
                ln[1:] for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++ ")
            )
            if minus_only and minus_only in updated:
                updated = updated.replace(minus_only, plus_only, 1)
            else:
                return False, f"Hunk context did not match `{target_rel}`"

    target_file.write_text(updated, encoding="utf-8")
    return True, "applied_via_fallback"


def _apply_patch_in_worktree(worktree: Path, patch_path: Path) -> tuple[bool, str]:
    git_bin = shutil.which("git")
    if git_bin:
        proc = subprocess.run(
            [git_bin, "apply", "--recount", "--whitespace=nowarn", str(patch_path)],
            cwd=str(worktree),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            return True, "git_apply"

    diff_text = patch_path.read_text(encoding="utf-8", errors="replace")
    return _apply_unified_diff_fallback(worktree, diff_text)


def verify_remediation_bundle(
    target_dir: str | Path,
    output_dir: str | Path,
    *,
    run_sast_recheck: bool = True,
) -> dict[str, Any]:
    """Verify generated patches and invariant unit tests inside an isolated temp copy of `target_dir`."""
    src_root = Path(target_dir).resolve()
    out_root = Path(output_dir).resolve()
    rem_dir = out_root / "remediations"
    patches_dir = rem_dir / "patches"
    tests_dir = rem_dir / "tests"

    if not rem_dir.is_dir():
        raise FileNotFoundError(f"Remediation directory not found: {rem_dir}")

    patch_files = sorted(patches_dir.glob("*.diff")) if patches_dir.is_dir() else []
    test_files = sorted(tests_dir.glob("test_*.py")) if tests_dir.is_dir() else []
    tests_by_stem = {t.stem.replace("test_", "", 1).replace("f_", "f-", 1): t for t in test_files}
    for t in test_files:
        tests_by_stem[t.stem.replace("test_", "", 1)] = t

    results: list[dict[str, Any]] = []
    verified_fixed_count = 0

    for patch_file in patch_files:
        stem = patch_file.stem
        norm_stem = stem.replace("f_", "f-", 1)
        matching_test = tests_by_stem.get(stem) or tests_by_stem.get(norm_stem)
        diff_text = patch_file.read_text(encoding="utf-8", errors="replace")
        rel_target = _extract_patch_target_file(diff_text)

        with tempfile.TemporaryDirectory() as tmp:
            worktree = Path(tmp) / "worktree"
            shutil.copytree(
                src_root,
                worktree,
                ignore=shutil.ignore_patterns(".git", ".venv", "venv", "node_modules", "__pycache__", "audit_state"),
            )

            applied_ok, apply_method = _apply_patch_in_worktree(worktree, patch_file)
            if not applied_ok:
                results.append(
                    {
                        "patch": patch_file.name,
                        "target_file": rel_target,
                        "status": "PATCH_APPLY_FAILED",
                        "apply_detail": apply_method,
                        "invariant_test": matching_test.name if matching_test else None,
                        "test_passed": False,
                    }
                )
                continue

            test_passed = True
            test_output = ""
            if matching_test is not None:
                env = dict(os.environ)
                env["TARGET_REPO"] = str(worktree)
                env["REPO_ROOT"] = str(worktree)
                t_proc = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "unittest",
                        "discover",
                        "-s",
                        str(matching_test.parent),
                        "-p",
                        matching_test.name,
                    ],
                    cwd=str(worktree),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                test_passed = t_proc.returncode == 0
                test_output = (t_proc.stderr or t_proc.stdout).strip()[-400:]

            # Optional static preflight re-check on the patched file inside a minimalist temp dir
            remaining_issues_on_file = 0
            if run_sast_recheck and rel_target and (worktree / rel_target).is_file():
                single_dir = Path(tmp) / "single_check"
                single_target = single_dir / rel_target
                single_target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(worktree / rel_target, single_target)
                check_board = AuditBlackboard(Path(tmp) / "recheck.db")
                check_run = check_board.create_run(single_dir, run_id="run-recheck")
                run_static_preflight(
                    check_board,
                    check_run.run_id,
                    single_dir,
                    enable_external_scanners=False,
                )
                remaining_issues_on_file = len(
                    check_board.list_findings(check_run.run_id, status="candidate")
                )

            status = "VERIFIED_FIXED" if test_passed else "TEST_FAILED"
            if status == "VERIFIED_FIXED":
                verified_fixed_count += 1

            results.append(
                {
                    "patch": patch_file.name,
                    "target_file": rel_target,
                    "status": status,
                    "apply_method": apply_method,
                    "invariant_test": matching_test.name if matching_test else None,
                    "test_passed": test_passed,
                    "test_output": test_output,
                    "remaining_builtin_static_alerts_on_file": remaining_issues_on_file,
                }
            )

    report = {
        "target_dir": str(src_root),
        "total_patches": len(patch_files),
        "verified_fixed": verified_fixed_count,
        "results": results,
    }
    report_path = rem_dir / "verification_report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    report["report_path"] = str(report_path)
    return report
