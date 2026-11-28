"""Standalone Antigravity `run_workflow` defensive remediation & invariant-test generator.

Reads already-verified findings from an existing SQLite audit blackboard
(`blackboard.db`) and generates:
  - Non-destructive unified diff patches (`remediations/patches/*.diff`)
  - AST-validated defensive security-invariant unit tests (`remediations/tests/test_*.py`)
  - Prioritized `remediations/remediation_plan.md`

Strictly defensive: never mutates the target repository and never generates
attack payloads or active probing scripts.

Inputs (`Args`):
  - output_dir: Directory containing `blackboard.db` (default: "audit_state")
  - run_id: Optional run ID (defaults to latest run in `blackboard.db`)
  - severities: List of severities to remediate (default: ["critical", "high"])
  - max_findings: Max findings to batch per run (default: 10)
  - model: Model tier for the remediation author (default: "inherit")
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

workspace_root = Path(WORKSPACES[0]).resolve() if WORKSPACES else Path.cwd().resolve()
output_arg = args.get("output_dir", "audit_state")
explicit_run_id = args.get("run_id")
severities = [s.lower() for s in (args.get("severities") or ["critical", "high"])]
max_findings = int(args.get("max_findings", 10))
author_model = args.get("model", "inherit")

output_dir = Path(output_arg)
if not output_dir.is_absolute():
    output_dir = (workspace_root / output_dir).resolve()
db_path = output_dir / "blackboard.db"


def run_cli(*cli_args: str) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(workspace_root) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    proc = subprocess.run(
        [sys.executable, "-m", "sec_audit", "--db", str(db_path), *cli_args],
        cwd=str(workspace_root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"sec_audit CLI failed ({' '.join(cli_args)}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return json.loads(proc.stdout)


phase("Phase 1: Load Verified Findings from Blackboard")
status_args = ["status"]
if explicit_run_id:
    status_args.extend(["--run-id", explicit_run_id])
summary = run_cli(*status_args)
run_id = summary["run"]["run_id"]
target_dir = summary["run"]["target_dir"]

verified = run_cli("list-findings", "--run-id", run_id, "--status", "verified")
selected = [f for f in verified if f["severity"] in severities][:max_findings]
log(
    f"Loaded {len(verified)} verified findings from {run_id}; "
    f"selected {len(selected)} ({', '.join(severities)}) for defensive patch + invariant test authoring"
)

REMEDIATION_SCHEMA = {
    "type": "object",
    "properties": {
        "remediations": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "finding_id": {"type": "string"},
                    "title": {"type": "string"},
                    "severity": {"type": "string"},
                    "file_path": {"type": "string"},
                    "summary": {"type": "string"},
                    "unified_diff": {"type": "string"},
                    "invariant_test_name": {"type": "string"},
                    "invariant_test_code": {"type": "string"},
                },
                "required": [
                    "finding_id",
                    "title",
                    "severity",
                    "file_path",
                    "summary",
                    "unified_diff",
                    "invariant_test_name",
                    "invariant_test_code",
                ],
            },
        }
    },
    "required": ["remediations"],
}

phase("Phase 2: Author Defensive Patches & Security-Invariant Unit Tests")

compact_targets = [
    {
        "finding_id": f["finding_id"],
        "title": f["title"],
        "cwe_id": f["cwe_id"],
        "severity": f["severity"],
        "file_path": f["file_path"],
        "start_line": f["start_line"],
        "end_line": f["end_line"],
        "analysis": f["analysis"],
        "remediation": f["remediation"],
    }
    for f in selected
]

prompt = f"""You are a defensive security engineer authoring non-destructive remediation patches and security-invariant unit tests.

Target repository (READ-ONLY — do NOT modify files inside it): {target_dir}

Verified findings to remediate:
{json.dumps(compact_targets, indent=2)}

Instructions:
1. Use `read_file` to inspect the exact lines in `{target_dir}/<file_path>` for every finding above.
2. For EACH finding, produce:
   - `summary`: concise 1-2 sentence explanation of the defensive fix.
   - `unified_diff`: a clean, accurate unified diff (`--- a/<file_path>` / `+++ b/<file_path>`) applying the minimal secure fix.
   - `invariant_test_name`: short lowercase slug (e.g., `parameterized_student_create`).
   - `invariant_test_code`: a self-contained Python `unittest` module that verifies the **defensive security invariant** statically (via AST/source inspection of the patched code or mocked in-process unit checks—no running network servers, no live probes, and no attack payloads). Must be syntactically valid Python 3.
3. Do NOT edit or write any files inside `{target_dir}`.
4. Return the complete JSON object via `finish`.
"""

result = await agent(
    prompt=prompt,
    schema=REMEDIATION_SCHEMA,
    role="Defensive Patch & Invariant Test Author",
    model=author_model,
    workspace="inherit",
)

phase("Phase 3: Validate Syntax & Persist Remediation Bundle")
with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
    json.dump(result, tmp, indent=2)
    tmp_path = tmp.name

try:
    saved = run_cli(
        "save-remediations",
        "--run-id",
        run_id,
        "--input",
        tmp_path,
        "--out",
        str(output_dir),
    )
finally:
    Path(tmp_path).unlink(missing_ok=True)

log(
    f"Saved {len(saved['patches'])} patch(es), {len(saved['tests'])} AST-validated invariant test(s), "
    f"warnings={len(saved['syntax_warnings'])}"
)

phase("Phase 4: Closed-Loop Worktree Patch Verification")
verified_bundle = run_cli(
    "verify-remediations",
    "--run-id",
    run_id,
    "--out",
    str(output_dir),
)
log(
    f"Closed-loop worktree verification: {verified_bundle['verified_fixed']}/{verified_bundle['total_patches']} "
    "patches applied cleanly and passed invariant unit tests in isolated worktree"
)
print(json.dumps({"saved": saved, "verification": verified_bundle}, indent=2))
