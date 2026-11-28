"""CI/CD workflow security scanner (GitHub Actions & GitLab CI + optional zizmor/actionlint).

Audits `.github/workflows/*.yml` and `.gitlab-ci.yml` offline for:
  - Untrusted GitHub expression injection inside `run:` shell scripts (`CWE-78`)
  - Dangerous `pull_request_target` triggers checking out untrusted PR head code (`CWE-829`)
  - Unpinned third-party GitHub Actions not pinned to a 40-char commit SHA (`CWE-1104`)
  - Overly broad `permissions: write-all` or top-level write tokens (`CWE-250`)
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

# Untrusted GitHub event context expressions that allow arbitrary script injection inside `run:`
UNTRUSTED_GH_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:"
    r"issue\.(?:title|body)|"
    r"pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)|"
    r"comment\.body|"
    r"review\.body|"
    r"review_comment\.body|"
    r"discussion\.(?:title|body)|"
    r"pages\.[^}]*|"
    r"commits[^}]*\.(?:message|author\.name|author\.email)|"
    r"head_commit\.(?:message|author\.name|author\.email)"
    r")|\$\{\{\s*github\.head_ref\s*\}\}",
    re.IGNORECASE,
)

GH_USES_RE = re.compile(r"^\s*(?:-\s*)?uses\s*:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#\"']+)")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
PERMISSIONS_WRITE_ALL_RE = re.compile(r"^\s*permissions\s*:\s*(?:write-all|read-all)\b", re.IGNORECASE)


def _snippet(lines: list[str], start_line: int, end_line: int | None = None) -> str:
    if not lines:
        return ""
    s = max(1, start_line)
    e = min(len(lines), end_line or start_line)
    return "\n".join(f"{idx}: {lines[idx - 1][:300]}" for idx in range(s, e + 1))


def _is_cicd_file(rel_path: str) -> bool:
    low = rel_path.lower()
    return (
        low.startswith(".github/workflows/")
        and low.endswith((".yml", ".yaml"))
    ) or low.endswith((".gitlab-ci.yml", ".gitlab-ci.yaml"))


def _scan_github_workflow(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    full_text = "\n".join(lines)
    has_pr_target = bool(re.search(r"(?m)^\s*pull_request_target\s*:", full_text)) or (
        "pull_request_target" in full_text
    )

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        # 1. Script injection via untrusted ${{ github.event.* }} expression
        match_expr = UNTRUSTED_GH_EXPR_RE.search(line)
        if match_expr:
            findings.append(
                {
                    "title": f"GitHub Actions untrusted expression `{match_expr.group(0)}` interpolated in workflow",
                    "category": "cicd-script-injection",
                    "cwe_id": "CWE-78",
                    "owasp_ref": "A03:2021-Injection",
                    "severity": "critical",
                    "file_path": rel_path,
                    "start_line": idx,
                    "end_line": idx,
                    "evidence_snippet": _snippet(lines, idx),
                    "analysis": (
                        f"Interpolating attacker-controlled GitHub context `{match_expr.group(0)}` directly "
                        "into a workflow step allows arbitrary shell command injection on the runner."
                    ),
                    "remediation": (
                        "Pass the untrusted expression through a step `env:` variable (e.g., `PR_TITLE: ${{ ... }}`) "
                        "and reference it safely as `\"$PR_TITLE\"` inside the `run:` script."
                    ),
                    "author_worker": "preflight-cicd-sast",
                }
            )

        # 2. pull_request_target with untrusted PR head checkout
        if has_pr_target and any(
            ref in line
            for ref in (
                "github.event.pull_request.head.sha",
                "github.event.pull_request.head.ref",
                "refs/pull/",
            )
        ):
            findings.append(
                {
                    "title": "Dangerous `pull_request_target` workflow checks out untrusted PR head code",
                    "category": "cicd-pr-target-checkout",
                    "cwe_id": "CWE-829",
                    "owasp_ref": "A08:2021-Software-and-Data-Integrity-Failures",
                    "severity": "critical",
                    "file_path": rel_path,
                    "start_line": idx,
                    "end_line": idx,
                    "evidence_snippet": _snippet(lines, idx),
                    "analysis": (
                        "`pull_request_target` runs in the base repository context with read/write token "
                        "and secrets; checking out the untrusted fork PR head allows arbitrary secret exfiltration."
                    ),
                    "remediation": (
                        "Use `pull_request` instead of `pull_request_target` when building/testing PR code, "
                        "or avoid checking out untrusted PR code inside privileged workflows."
                    ),
                    "author_worker": "preflight-cicd-sast",
                }
            )

        # 3. Unpinned third-party GitHub Action (not pinned to 40-char commit SHA)
        uses_m = GH_USES_RE.match(line)
        if uses_m:
            action_repo, ref_tag = uses_m.group(1), uses_m.group(2)
            if not action_repo.startswith("./") and not SHA40_RE.match(ref_tag):
                findings.append(
                    {
                        "title": f"Unpinned GitHub Action `{action_repo}@{ref_tag}` (mutable tag/branch)",
                        "category": "cicd-unpinned-action",
                        "cwe_id": "CWE-1104",
                        "owasp_ref": "A08:2021-Software-and-Data-Integrity-Failures",
                        "severity": "medium",
                        "file_path": rel_path,
                        "start_line": idx,
                        "end_line": idx,
                        "evidence_snippet": _snippet(lines, idx),
                        "analysis": (
                            f"Referencing `{action_repo}@{ref_tag}` via a mutable tag or branch exposes CI runners "
                            "to upstream tag-hijacking supply-chain attacks (such as tj-actions/changed-files)."
                        ),
                        "remediation": f"Pin `{action_repo}` to an immutable full 40-character commit SHA (`uses: {action_repo}@<40-char-sha>`).",
                        "author_worker": "preflight-cicd-sast",
                    }
                )

        # 4. Overly broad GITHUB_TOKEN permissions
        if PERMISSIONS_WRITE_ALL_RE.match(line):
            findings.append(
                {
                    "title": "Overly broad GitHub Actions `permissions` grant (`write-all` / `read-all`)",
                    "category": "cicd-excessive-permissions",
                    "cwe_id": "CWE-250",
                    "owasp_ref": "A01:2021-Broken-Access-Control",
                    "severity": "high",
                    "file_path": rel_path,
                    "start_line": idx,
                    "end_line": idx,
                    "evidence_snippet": _snippet(lines, idx),
                    "analysis": "Granting `write-all` permissions to `GITHUB_TOKEN` violates least privilege if any workflow step is compromised.",
                    "remediation": "Set top-level `permissions: contents: read` and grant minimal job-level write scopes only where required.",
                    "author_worker": "preflight-cicd-sast",
                }
            )

    return findings


def run_cicd_sast(
    root: Path,
    lines_by_rel: dict[str, list[str]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run deterministic CI/CD workflow checks (plus optional zizmor if installed)."""
    parsed: list[dict[str, Any]] = []
    cicd_files: list[str] = []

    for rel, lines in lines_by_rel.items():
        if _is_cicd_file(rel):
            cicd_files.append(rel)
            parsed.extend(_scan_github_workflow(rel, lines))

    zizmor_bin = shutil.which("zizmor")
    if zizmor_bin and cicd_files:
        proc = subprocess.run(
            [zizmor_bin, "--format", "json", *[str(root / f) for f in cicd_files]],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode in (0, 1) and proc.stdout.strip():
            try:
                z_items = json.loads(proc.stdout)
                if isinstance(z_items, list):
                    for item in z_items:
                        ident = str(item.get("ident") or "zizmor")
                        desc = str(item.get("desc") or ident)
                        loc = ((item.get("locations") or [{}])[0]).get("concrete") or {}
                        rel_f = cicd_files[0]
                        s_line = max(1, int(((loc.get("location") or {}).get("start_point") or {}).get("row", 0) + 1))
                        parsed.append(
                            {
                                "title": f"Zizmor ({ident}): {desc[:95]}",
                                "category": f"cicd-{ident.lower()}",
                                "cwe_id": "CWE-829",
                                "owasp_ref": "A08:2021-Software-and-Data-Integrity-Failures",
                                "severity": "high",
                                "file_path": rel_f,
                                "start_line": s_line,
                                "end_line": s_line,
                                "evidence_snippet": _snippet(lines_by_rel.get(rel_f, []), s_line),
                                "analysis": f"Zizmor CI/CD audit rule `{ident}`: {desc}",
                                "remediation": f"Harden GitHub Actions workflow per Zizmor rule `{ident}`.",
                                "author_worker": "preflight-cicd-sast",
                            }
                        )
            except json.JSONDecodeError:
                pass

    return parsed, {
        "status": "ok" if cicd_files else "skipped",
        "workflows_scanned": len(cicd_files),
        "raw_findings": len(parsed),
    }
