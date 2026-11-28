"""Non-destructive defensive remediation & security-invariant test exporter.

Persists reviewed unified diffs, AST-validated defensive unit tests, and an
engineering remediation plan under `<output_dir>/remediations/` without
mutating the target repository on disk.
"""

from __future__ import annotations

import ast
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

SAFE_SLUG_RE = re.compile(r"[^a-zA-Z0-9_]+")


def _slug(value: str) -> str:
    cleaned = SAFE_SLUG_RE.sub("_", value.strip().lower()).strip("_")
    return cleaned[:48] or "item"


def validate_python_syntax(code: str, filename: str = "<generated_test>") -> tuple[bool, str]:
    """Validate that generated Python unit test code parses cleanly via AST."""
    try:
        ast.parse(code, filename=filename)
        return True, ""
    except SyntaxError as exc:
        return False, f"SyntaxError at line {exc.lineno}: {exc.msg}"


def check_patch_applies_cleanly(target_dir: str | Path, patch_file: Path) -> tuple[str, str]:
    """Read-only `git apply --check` against target_dir (never modifies target files)."""
    git_bin = shutil.which("git")
    target = Path(target_dir)
    if not git_bin or not target.exists() or not (target / ".git").exists():
        return "not_checked", ""
    proc = subprocess.run(
        [git_bin, "-C", str(target), "apply", "--check", str(patch_file)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode == 0:
        return "clean_apply", ""
    return "needs_review", (proc.stderr or proc.stdout).strip()[:200]


def write_remediation_bundle(
    output_dir: str | Path,
    run_id: str,
    target_dir: str,
    remediations: list[dict[str, Any]],
) -> dict[str, Any]:
    """Write defensive patches, AST-validated invariant unit tests, and remediation_plan.md.

    Each item in `remediations` supports:
      - finding_id: str (e.g., "F-018")
      - title: str
      - severity: str
      - file_path: str
      - summary: str
      - unified_diff: str (optional unified patch text)
      - invariant_test_name: str (optional filename stem)
      - invariant_test_code: str (optional Python unit test verifying the defensive invariant)
    """
    base = Path(output_dir).resolve() / "remediations"
    patches_dir = base / "patches"
    tests_dir = base / "tests"
    patches_dir.mkdir(parents=True, exist_ok=True)
    tests_dir.mkdir(parents=True, exist_ok=True)

    written_patches: list[str] = []
    written_tests: list[str] = []
    patch_checks: dict[str, str] = {}
    syntax_warnings: list[dict[str, str]] = []

    plan_lines: list[str] = [
        f"# Defensive Remediation & Invariant Test Plan ({run_id})",
        "",
        f"- **Target Repository (Read-Only):** `{target_dir}`",
        f"- **Remediation Bundles Generated:** `{len(remediations)}`",
        "- **Mode:** Non-destructive export (apply diffs manually after review via `git apply --check <patch>`).",
        "",
        "## Remediation Matrix",
        "",
        "| Finding | Severity | Target File | Patch Artifact | Dry-Run Check | Invariant Test |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    details: list[str] = []

    for item in remediations:
        fid = str(item.get("finding_id") or "F-000").strip()
        title = str(item.get("title") or fid).strip()
        severity = str(item.get("severity") or "medium").upper().strip()
        file_path = str(item.get("file_path") or "").strip()
        summary = str(item.get("summary") or "").strip()
        diff_text = str(item.get("unified_diff") or "").strip()
        test_code = str(item.get("invariant_test_code") or "").strip()
        stem = _slug(f"{fid}_{item.get('invariant_test_name') or Path(file_path).stem or title}")

        patch_rel = "—"
        check_label = "—"
        if diff_text:
            patch_file = patches_dir / f"{stem}.diff"
            patch_file.write_text(diff_text + "\n", encoding="utf-8")
            written_patches.append(str(patch_file))
            patch_rel = f"`patches/{patch_file.name}`"
            status_code, _ = check_patch_applies_cleanly(target_dir, patch_file)
            patch_checks[patch_file.name] = status_code
            check_label = f"`{status_code}`"

        test_rel = "—"
        if test_code:
            ok, err = validate_python_syntax(test_code, filename=f"test_{stem}.py")
            if ok:
                test_file = tests_dir / f"test_{stem}.py"
                test_file.write_text(test_code + "\n", encoding="utf-8")
                written_tests.append(str(test_file))
                test_rel = f"`tests/{test_file.name}`"
            else:
                syntax_warnings.append({"finding_id": fid, "error": err})
                test_rel = f"_skipped ({err})_"

        plan_lines.append(
            f"| {fid} | **{severity}** | `{file_path}` | {patch_rel} | {check_label} | {test_rel} |"
        )

        details.extend(
            [
                f"### {fid} — {title} (`{severity}`)",
                "",
                f"- **Target File:** `{file_path}`",
                f"- **Defensive Change Summary:** {summary}",
                f"- **Patch File:** {patch_rel} ({check_label})",
                f"- **Invariant Unit Test:** {test_rel}",
                "",
            ]
        )

    plan_lines.extend(["", "## Detailed Remediation Guidance", "", *details])
    if syntax_warnings:
        plan_lines.extend(["## Skipped Test Syntax Warnings", ""])
        for w in syntax_warnings:
            plan_lines.append(f"- **{w['finding_id']}**: {w['error']}")
        plan_lines.append("")

    plan_path = base / "remediation_plan.md"
    plan_path.write_text("\n".join(plan_lines), encoding="utf-8")

    return {
        "remediation_dir": str(base),
        "plan_markdown": str(plan_path),
        "patches": written_patches,
        "patch_checks": patch_checks,
        "tests": written_tests,
        "syntax_warnings": syntax_warnings,
    }
