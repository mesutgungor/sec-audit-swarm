"""Deterministic Diff-Hunk Line-Anchoring & GitHub/GitLab PR Inline Review Exporter.

Inspired by `alibaba/open-code-review`'s independent comment-positioning module:
  - Parses exact `git diff --unified=0` added/modified line hunks per file
  - Verifies every finding's `start_line..end_line` against actual lines on disk
    to catch and auto-correct small line-number drift before posting
  - Classifies each finding as `in_diff_hunk` (safe for inline PR comments),
    `near_diff_hunk`, `outside_diff`, or `unanchored_out_of_bounds`
  - Emits ready-to-post GitHub Pull Request Review JSON, GitLab MR Discussion JSON,
    and a concise Markdown PR summary comment.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sec_audit.blackboard import AuditBlackboard

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
SNIPPET_LINE_PREFIX_RE = re.compile(r"^\s*\d+\s*:\s?(.*)$")


@dataclass
class DiffHunk:
    new_start: int
    new_count: int

    @property
    def new_end(self) -> int:
        if self.new_count <= 0:
            return self.new_start
        return self.new_start + self.new_count - 1

    def contains(self, line: int) -> bool:
        return self.new_count > 0 and self.new_start <= line <= self.new_end


@dataclass
class DiffIndex:
    base_ref: str
    hunks_by_file: dict[str, list[DiffHunk]] = field(default_factory=dict)
    untracked_files: set[str] = field(default_factory=set)

    def has_file(self, rel_path: str) -> bool:
        return rel_path in self.hunks_by_file or rel_path in self.untracked_files

    def find_containing_hunk(self, rel_path: str, line: int) -> DiffHunk | None:
        for h in self.hunks_by_file.get(rel_path, []):
            if h.contains(line):
                return h
        return None

    def nearest_hunk_distance(self, rel_path: str, line: int) -> int | None:
        hunks = self.hunks_by_file.get(rel_path, [])
        if not hunks:
            return None
        best: int | None = None
        for h in hunks:
            if h.new_count <= 0:
                dist = abs(line - h.new_start)
            elif h.new_start <= line <= h.new_end:
                dist = 0
            elif line < h.new_start:
                dist = h.new_start - line
            else:
                dist = line - h.new_end
            if best is None or dist < best:
                best = dist
        return best


def parse_git_diff_hunks(target_dir: str | Path, base_ref: str | None = None) -> DiffIndex:
    """Parse exact added/modified diff hunks from `git diff --unified=0`."""
    root = Path(target_dir).resolve()
    ref_label = base_ref or "HEAD"
    index = DiffIndex(base_ref=ref_label)
    git_bin = shutil.which("git")
    if not git_bin or not (root / ".git").exists():
        return index

    cmd = [git_bin, "-C", str(root), "diff", "--unified=0"]
    if base_ref:
        cmd.append(base_ref)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)

    current_file: str | None = None
    for raw in proc.stdout.splitlines():
        if raw.startswith("+++ b/"):
            current_file = raw[6:].strip()
            index.hunks_by_file.setdefault(current_file, [])
        elif raw.startswith("+++ /dev/null"):
            current_file = None
        elif raw.startswith("@@ ") and current_file:
            m = HUNK_RE.match(raw)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                index.hunks_by_file[current_file].append(DiffHunk(new_start=start, new_count=count))

    # Also treat untracked files as newly added full-file hunks
    untracked = subprocess.run(
        [git_bin, "-C", str(root), "ls-files", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    for line in untracked.stdout.splitlines():
        rel = line.strip()
        if not rel:
            continue
        full = root / rel
        if full.is_file():
            try:
                lc = len(full.read_text(encoding="utf-8", errors="replace").splitlines())
            except OSError:
                lc = 0
            index.untracked_files.add(rel)
            if lc > 0:
                index.hunks_by_file.setdefault(rel, []).append(DiffHunk(new_start=1, new_count=lc))

    return index


def _extract_snippet_anchors(snippet: str) -> list[str]:
    """Extract distinctive non-empty code lines from a finding's evidence snippet."""
    anchors: list[str] = []
    for raw in snippet.splitlines():
        m = SNIPPET_LINE_PREFIX_RE.match(raw)
        clean = (m.group(1) if m else raw).strip()
        if len(clean) >= 6:
            anchors.append(clean)
    return anchors


def _verify_and_correct_line_on_disk(
    root: Path,
    rel_path: str,
    start_line: int,
    end_line: int,
    snippet: str,
    search_radius: int = 6,
) -> dict[str, Any]:
    """Verify the cited line exists on disk and auto-correct small line-number drift."""
    file_path = (root / rel_path).resolve()
    if not file_path.is_file():
        return {
            "exists": False,
            "verified_start": start_line,
            "verified_end": end_line,
            "drift_corrected": False,
            "drift_delta": 0,
            "reason": "File not found on disk",
        }
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {
            "exists": False,
            "verified_start": start_line,
            "verified_end": end_line,
            "drift_corrected": False,
            "drift_delta": 0,
            "reason": "Unable to read file",
        }

    total = len(lines)
    if total == 0 or start_line < 1 or start_line > total:
        return {
            "exists": True,
            "out_of_bounds": True,
            "verified_start": max(1, min(start_line, max(1, total))),
            "verified_end": max(1, min(end_line, max(1, total))),
            "drift_corrected": False,
            "drift_delta": 0,
            "reason": f"Line {start_line} out of bounds (file has {total} lines)",
        }

    clamped_end = max(start_line, min(end_line, total))
    anchors = _extract_snippet_anchors(snippet)
    if not anchors:
        return {
            "exists": True,
            "out_of_bounds": False,
            "verified_start": start_line,
            "verified_end": clamped_end,
            "drift_corrected": False,
            "drift_delta": 0,
            "reason": "Line within file bounds (no distinctive snippet tokens to cross-check)",
        }

    # Check exact cited window first
    window_text = [lines[i - 1].strip() for i in range(start_line, clamped_end + 1)]
    if any(a in ln for a in anchors for ln in window_text):
        return {
            "exists": True,
            "out_of_bounds": False,
            "verified_start": start_line,
            "verified_end": clamped_end,
            "drift_corrected": False,
            "drift_delta": 0,
            "reason": "Exact line match confirmed on disk",
        }

    # Search nearby +/- search_radius lines to catch small drift
    low = max(1, start_line - search_radius)
    high = min(total, clamped_end + search_radius)
    best_line: int | None = None
    best_dist = 999
    for ln_no in range(low, high + 1):
        text = lines[ln_no - 1].strip()
        if any(a in text for a in anchors):
            dist = abs(ln_no - start_line)
            if dist < best_dist:
                best_dist = dist
                best_line = ln_no

    if best_line is not None and best_line != start_line:
        span = max(0, clamped_end - start_line)
        new_end = min(total, best_line + span)
        return {
            "exists": True,
            "out_of_bounds": False,
            "verified_start": best_line,
            "verified_end": new_end,
            "drift_corrected": True,
            "drift_delta": best_line - start_line,
            "reason": f"Snippet drifted by {best_line - start_line:+d} line(s); re-anchored to line {best_line}",
        }

    return {
        "exists": True,
        "out_of_bounds": False,
        "verified_start": start_line,
        "verified_end": clamped_end,
        "drift_corrected": False,
        "drift_delta": 0,
        "reason": "Line within file bounds (snippet did not literally match nearby lines)",
    }


def _format_inline_comment_body(f: dict[str, Any], anchor_info: dict[str, Any]) -> str:
    sev = str(f.get("severity", "medium")).upper()
    parts = [
        f"**[{sev}] {f['title']}** (`{f['cwe_id']}` · `{f['finding_id']}`)",
        "",
        f"**Analysis:** {f['analysis']}",
    ]
    if f.get("verification_rationale"):
        parts.extend(["", f"**Verification:** {f['verification_rationale']}"])
    parts.extend(["", f"**Recommended Fix:** {f['remediation']}"])
    if anchor_info.get("drift_corrected"):
        parts.extend(
            [
                "",
                f"_Positioning note: {anchor_info['reason']}._",
            ]
        )
    return "\n".join(parts)


def build_pr_review_payloads(
    target_dir: str | Path,
    findings: list[dict[str, Any]],
    *,
    base_ref: str | None = None,
    context_margin: int = 3,
    request_changes_on: tuple[str, ...] = ("critical", "high"),
) -> dict[str, Any]:
    """Anchor findings against Git diff hunks and build GitHub, GitLab, and Markdown payloads."""
    root = Path(target_dir).resolve()
    diff_index = parse_git_diff_hunks(root, base_ref=base_ref)
    blocking_sevs = {s.lower() for s in request_changes_on}

    github_comments: list[dict[str, Any]] = []
    gitlab_discussions: list[dict[str, Any]] = []
    anchored_records: list[dict[str, Any]] = []
    summary_only_findings: list[dict[str, Any]] = []

    drift_corrected_count = 0

    for f in findings:
        rel_path = str(f["file_path"])
        raw_start = int(f["start_line"])
        raw_end = int(f.get("end_line") or raw_start)
        disk_check = _verify_and_correct_line_on_disk(
            root, rel_path, raw_start, raw_end, str(f.get("evidence_snippet") or "")
        )
        if disk_check.get("drift_corrected"):
            drift_corrected_count += 1

        v_start = int(disk_check["verified_start"])
        v_end = int(disk_check["verified_end"])

        if not disk_check.get("exists") or disk_check.get("out_of_bounds"):
            anchor_status = "unanchored_out_of_bounds"
        else:
            hunk_start = diff_index.find_containing_hunk(rel_path, v_start)
            hunk_end = diff_index.find_containing_hunk(rel_path, v_end)
            if hunk_start is not None or hunk_end is not None:
                anchor_status = "in_diff_hunk"
                chosen_hunk = hunk_end or hunk_start
                assert chosen_hunk is not None
                inline_end = v_end if chosen_hunk.contains(v_end) else v_start
                inline_start = v_start if chosen_hunk.contains(v_start) else inline_end

                body = _format_inline_comment_body(f, disk_check)
                gh_comment: dict[str, Any] = {
                    "path": rel_path,
                    "line": inline_end,
                    "side": "RIGHT",
                    "body": body,
                }
                if inline_start < inline_end:
                    gh_comment["start_line"] = inline_start
                    gh_comment["start_side"] = "RIGHT"
                github_comments.append(gh_comment)

                gitlab_discussions.append(
                    {
                        "body": body,
                        "position": {
                            "position_type": "text",
                            "new_path": rel_path,
                            "new_line": inline_end,
                        },
                    }
                )
            else:
                dist = diff_index.nearest_hunk_distance(rel_path, v_start)
                if dist is not None and dist <= context_margin:
                    anchor_status = "near_diff_hunk"
                else:
                    anchor_status = "outside_diff"

        rec = {
            "finding_id": f["finding_id"],
            "file_path": rel_path,
            "original_line": raw_start,
            "verified_start_line": v_start,
            "verified_end_line": v_end,
            "severity": f["severity"],
            "cwe_id": f["cwe_id"],
            "title": f["title"],
            "anchor_status": anchor_status,
            "drift_corrected": bool(disk_check.get("drift_corrected")),
            "positioning_reason": disk_check["reason"],
        }
        anchored_records.append(rec)
        if anchor_status != "in_diff_hunk":
            summary_only_findings.append({**f, "_anchor": rec})

    has_blocking = any(str(f.get("severity", "")).lower() in blocking_sevs for f in findings)
    gh_event = "REQUEST_CHANGES" if has_blocking else "COMMENT"

    md_lines = [
        "## Defensive Security PR Review",
        "",
        f"- **Base Ref:** `{diff_index.base_ref}`",
        f"- **Total Findings Evaluated:** `{len(findings)}`",
        f"- **Inline Diff-Anchored Comments:** `{len(github_comments)}`",
        f"- **Summary-Only Findings (Outside Diff Hunks):** `{len(summary_only_findings)}`",
        f"- **Auto-Corrected Line Drifts:** `{drift_corrected_count}`",
        f"- **Recommended Review Verdict:** `{gh_event}`",
        "",
    ]
    if findings:
        md_lines.extend(
            [
                "| ID | Severity | CWE | Location | Placement | Title |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for rec in anchored_records:
            md_lines.append(
                f"| `{rec['finding_id']}` | **{rec['severity'].upper()}** | `{rec['cwe_id']}` | "
                f"`{rec['file_path']}:{rec['verified_start_line']}` | `{rec['anchor_status']}` | {rec['title']} |"
            )
        md_lines.append("")
    else:
        md_lines.append("_No verified security findings detected for this change set._\n")

    if summary_only_findings:
        md_lines.extend(["### Findings Outside Changed Diff Hunks (Not Posted Inline)", ""])
        for sf in summary_only_findings:
            rec = sf["_anchor"]
            md_lines.append(
                f"- **{sf['finding_id']}** (`{sf['severity'].upper()}`, `{sf['cwe_id']}`) at "
                f"`{sf['file_path']}:{rec['verified_start_line']}` (`{rec['anchor_status']}`): "
                f"{sf['title']} — {sf['remediation']}"
            )
        md_lines.append("")

    summary_markdown = "\n".join(md_lines)

    return {
        "base_ref": diff_index.base_ref,
        "stats": {
            "total_findings": len(findings),
            "inline_anchored": len(github_comments),
            "summary_only": len(summary_only_findings),
            "drift_corrected": drift_corrected_count,
            "recommended_event": gh_event,
        },
        "anchored_records": anchored_records,
        "github_review": {
            "event": gh_event,
            "body": summary_markdown,
            "comments": github_comments,
        },
        "gitlab_review": {
            "summary_note": summary_markdown,
            "discussions": gitlab_discussions,
        },
        "markdown": summary_markdown,
    }


def export_pr_review(
    board: AuditBlackboard,
    run_id: str,
    output_dir: str | Path,
    *,
    base_ref: str | None = None,
    status: str = "verified",
) -> dict[str, Any]:
    """Write GitHub PR review JSON, GitLab MR discussions JSON, and Markdown PR summary."""
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    summary = board.summary(run_id)
    target_dir = summary["run"]["target_dir"]
    findings = board.list_findings(run_id, status=None if status == "all" else status)

    result = build_pr_review_payloads(target_dir, findings, base_ref=base_ref)

    gh_path = out / "github_pr_review.json"
    gl_path = out / "gitlab_mr_review.json"
    md_path = out / "pr_review_comment.md"

    gh_path.write_text(json.dumps(result["github_review"], indent=2) + "\n", encoding="utf-8")
    gl_path.write_text(json.dumps(result["gitlab_review"], indent=2) + "\n", encoding="utf-8")
    md_path.write_text(result["markdown"], encoding="utf-8")

    return {
        "run_id": run_id,
        "base_ref": result["base_ref"],
        "stats": result["stats"],
        "files": {
            "github_pr_review": str(gh_path),
            "gitlab_mr_review": str(gl_path),
            "pr_review_markdown": str(md_path),
        },
    }
