"""Incremental Git-Diff / PR audit scoping, `.sec-audit-ignore` suppression, and CI policy gating."""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass
class DiffScope:
    since_ref: str
    # rel_path -> set of modified 1-based line numbers (empty set means whole file added/modified)
    changed_files: dict[str, set[int]] = field(default_factory=dict)

    def includes_file(self, rel_path: str) -> bool:
        return rel_path in self.changed_files

    def includes_finding(self, rel_path: str, start_line: int, end_line: int | None = None) -> bool:
        if rel_path not in self.changed_files:
            return False
        lines = self.changed_files[rel_path]
        if not lines:
            return True  # whole file is new/untracked
        s = max(1, int(start_line))
        e = max(s, int(end_line) if end_line is not None else s)
        # Allow a 3-line context margin around modified lines
        return any((ln - 3) <= k <= (ln + 3) for ln in range(s, e + 1) for k in lines)


def compute_diff_scope(target_dir: str | Path, since_ref: str) -> DiffScope:
    """Compute modified files and changed line ranges since `since_ref` (plus untracked files)."""
    root = Path(target_dir).resolve()
    git_bin = shutil.which("git")
    scope = DiffScope(since_ref=since_ref)
    if not git_bin or not (root / ".git").exists():
        return scope

    proc = subprocess.run(
        [git_bin, "-C", str(root), "diff", "--unified=0", since_ref],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    current_file: str | None = None
    for raw in proc.stdout.splitlines():
        if raw.startswith("+++ b/"):
            current_file = raw[6:].strip()
            scope.changed_files.setdefault(current_file, set())
        elif raw.startswith("@@ ") and current_file:
            m = HUNK_HEADER_RE.match(raw)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                if count > 0:
                    scope.changed_files[current_file].update(range(start, start + count))

    # Include untracked files as full-file changes
    untracked = subprocess.run(
        [git_bin, "-C", str(root), "ls-files", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    for line in untracked.stdout.splitlines():
        rel = line.strip()
        if rel:
            scope.changed_files.setdefault(rel, set())

    return scope


@dataclass
class IgnoreRules:
    fingerprints: set[str] = field(default_factory=set)
    cwes: set[str] = field(default_factory=set)
    file_prefixes: list[str] = field(default_factory=list)
    file_lines: set[tuple[str, int]] = field(default_factory=set)

    def is_ignored(
        self,
        *,
        file_path: str,
        start_line: int,
        cwe_id: str,
        fingerprint: str = "",
    ) -> bool:
        if fingerprint and fingerprint in self.fingerprints:
            return True
        if cwe_id.upper().strip() in self.cwes:
            return True
        if (file_path, int(start_line)) in self.file_lines:
            return True
        for prefix in self.file_prefixes:
            if file_path == prefix or file_path.startswith(prefix.rstrip("/") + "/"):
                return True
        return False


def load_ignore_rules(target_dir: str | Path) -> IgnoreRules:
    """Parse `.sec-audit-ignore` if present in `target_dir`.

    Supported entry formats (one per line, `#` comments allowed):
      - `CWE-328` (ignore a CWE ID repo-wide)
      - `fp:<16-hex-fingerprint>` (ignore a specific finding fingerprint)
      - `path/to/file.py:42` (ignore a specific file:line)
      - `vendor/` or `legacy/foo.py` (ignore a file or directory prefix)
    """
    rules = IgnoreRules()
    ignore_file = Path(target_dir).resolve() / ".sec-audit-ignore"
    if not ignore_file.is_file():
        return rules

    try:
        lines = ignore_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return rules

    for raw in lines:
        entry = raw.split("#", 1)[0].strip()
        if not entry:
            continue
        if entry.upper().startswith("CWE-"):
            rules.cwes.add(entry.upper())
        elif entry.lower().startswith("fp:"):
            rules.fingerprints.add(entry[3:].strip())
        elif ":" in entry and entry.rsplit(":", 1)[1].isdigit():
            f_part, ln_part = entry.rsplit(":", 1)
            rules.file_lines.add((f_part.strip(), int(ln_part)))
        else:
            rules.file_prefixes.append(entry)

    return rules


def evaluate_policy_gate(
    verified_findings: list[dict[str, Any]],
    fail_on_severities: list[str],
    *,
    include_hardening_notes: bool = False,
) -> dict[str, Any]:
    """Evaluate CI policy gate against verified findings.

    By default only `vulnerability` findings block CI merges (`hardening_note`
    items are reported separately unless `include_hardening_notes=True`).
    `needs_validation` findings carry `severity='unassigned'` and never block.
    """
    threshold_set = {s.lower().strip() for s in fail_on_severities if s.strip()}
    blocking = []
    hardening_skipped = 0
    for f in verified_findings:
        kind = str(f.get("finding_kind") or "vulnerability").lower()
        sev = str(f.get("severity") or "").lower()
        if sev not in threshold_set:
            continue
        if kind == "hardening_note" and not include_hardening_notes:
            hardening_skipped += 1
            continue
        blocking.append(
            {
                "finding_id": f["finding_id"],
                "severity": f["severity"],
                "finding_kind": kind,
                "cwe_id": f["cwe_id"],
                "location": f"{f['file_path']}:{f['start_line']}",
                "title": f["title"],
            }
        )
    return {
        "passed": len(blocking) == 0,
        "fail_on": sorted(threshold_set),
        "include_hardening_notes": include_hardening_notes,
        "hardening_notes_non_blocking": hardening_skipped,
        "blocking_count": len(blocking),
        "blocking_findings": blocking,
    }
