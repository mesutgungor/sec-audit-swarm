"""Antigravity `run_workflow` multi-agent defensive source-code audit pipeline.

Architecture:
  Phase 1 (Preflight & Ledger) -> Deterministic AST/SAST/IaC/SCA/AI-MCP scan + Coverage Ledger + optional additive resume
  Phase 2 (Specialist Fan)     -> 5 parallel read-only Gemini auditors guided by modular domain playbooks & semantic file groups
  Phase 2.5 (Coverage Critic)  -> Deterministic ledger audit + critic check for any unexamined high-risk routes/groups
  Phase 3 (Adversarial Verify) -> Independent static verifier attempts to disprove candidates (verified | needs_validation | rejected + vulnerability | hardening_note)
  Phase 4 (Validate & Export)  -> Deterministic pre-export record/ledger validation + SARIF, Markdown, NEEDS-VALIDATION, Semgrep, Threat Model & SBOM

Inputs (`Args`):
  - target_dir: Relative or absolute path to local repo to audit (default: "sample_app")
  - output_dir: Relative or absolute output directory for DB & exports (default: "audit_state")
  - resume_from: Optional prior run_id in blackboard DB for additive/resumable auditing
  - auditor_model: Model tier for parallel auditors ("inherit", "pro", "flash"; default: "flash")
  - verifier_model: Model tier for independent static verifier (default: "inherit")
"""

import json
import os
import subprocess
import sys
from pathlib import Path

workspace_root = Path(WORKSPACES[0]).resolve() if WORKSPACES else Path.cwd().resolve()
references_dir = workspace_root / ".agents" / "skills" / "defensive-audit-swarm" / "references"

target_arg = args.get("target_dir", "sample_app")
output_arg = args.get("output_dir", "audit_state")
resume_from = args.get("resume_from") or None
auditor_model = args.get("auditor_model", "flash")
verifier_model = args.get("verifier_model", "inherit")
enable_external_scanners = bool(args.get("enable_external_scanners", True))
enable_iac_scanners = bool(args.get("enable_iac_scanners", True))
enable_sca_scanners = bool(args.get("enable_sca_scanners", True))
semgrep_configs = args.get("semgrep_configs") or []

target_dir = Path(target_arg)
if not target_dir.is_absolute():
    target_dir = (workspace_root / target_dir).resolve()

output_dir = Path(output_arg)
if not output_dir.is_absolute():
    output_dir = (workspace_root / output_dir).resolve()

db_path = output_dir / "blackboard.db"


def load_playbook(filename: str) -> str:
    p = references_dir / filename
    if p.is_file():
        return p.read_text(encoding="utf-8", errors="replace")
    return ""


def run_cli(*cli_args: str, allow_nonzero: bool = False) -> dict:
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
    if proc.returncode != 0 and not allow_nonzero:
        raise RuntimeError(
            f"sec_audit CLI failed ({' '.join(cli_args)}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return json.loads(proc.stdout)


# ---------------------------------------------------------------------------
# Phase 1: Deterministic Static Preflight & Coverage Ledger Seeding
# ---------------------------------------------------------------------------
phase("Phase 1: Deterministic Static Preflight & Coverage Ledger")
init_args = ["init", str(target_dir)]
if not enable_external_scanners:
    init_args.append("--no-external-scanners")
if not enable_iac_scanners:
    init_args.append("--no-iac-scanners")
if not enable_sca_scanners:
    init_args.append("--no-sca-scanners")
if resume_from:
    init_args.extend(["--resume-from", str(resume_from)])
for cfg in semgrep_configs:
    init_args.extend(["--semgrep-config", str(cfg)])

init_info = run_cli(*init_args)
run_id = init_info["run_id"]
assets = run_cli("list-assets", "--run-id", run_id)
preflight_findings = run_cli("list-findings", "--run-id", run_id, "--status", "candidate")
coverage_info = run_cli("coverage", "list", "--run-id", run_id)
coverage_units = coverage_info.get("units", [])

ext = init_info.get("external_scanners", {})
ok_scanners = [k for k, v in ext.items() if isinstance(v, dict) and v.get("status") == "ok"]
log(
    f"Initialized {run_id} for {target_dir} | "
    f"files={init_info['files_indexed']} routes={init_info['routes_found']} "
    f"coverage_units={len(coverage_units)} "
    f"preflight_candidates={len(preflight_findings)} "
    f"scanners_ok={','.join(ok_scanners) or 'none'}"
)
if init_info.get("resume_stats"):
    log(f"Additive resume stats: {json.dumps(init_info['resume_stats'])}")

asset_summary_lines = [
    f"- [{a['asset_type']}] {a['path']} ({a['language']})" for a in assets
]
asset_summary = "\n".join(asset_summary_lines[:120])


def format_domain_coverage_units(domain_name: str) -> tuple[str, list[str]]:
    # Only assign pending or stale_needs_revalidation units (skip already audited units from additive resume!)
    relevant = [
        u for u in coverage_units
        if u["domain"] == domain_name and u["status"] in ("pending", "stale_needs_revalidation")
    ][:12]
    if not relevant:
        return "_All coverage units for this domain are already audited or none matched._", []
    lines = []
    unit_ids = []
    for u in relevant:
        unit_ids.append(u["unit_id"])
        lines.append(
            f"- **{u['unit_id']}** [{u['unit_type']} | `{u['status']}`] {u['label']} -> files: {', '.join(u['files'][:8])}"
        )
    return "\n".join(lines), unit_ids


# ---------------------------------------------------------------------------
# Phase 2: Parallel Defensive Specialist Auditors (Coverage-Led)
# ---------------------------------------------------------------------------
phase("Phase 2: Coverage-Led Specialist Static Audits")

FINDING_LIST_SCHEMA = {
    "type": "object",
    "properties": {
        "domain": {"type": "string"},
        "audited_units": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "unit_id": {"type": "string"},
                    "status": {"type": "string", "enum": ["audited", "not_applicable", "deferred"]},
                    "notes": {"type": "string"},
                },
                "required": ["unit_id", "status"],
            },
        },
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "category": {"type": "string"},
                    "cwe_id": {"type": "string"},
                    "owasp_ref": {"type": "string"},
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                    },
                    "finding_kind": {
                        "type": "string",
                        "enum": ["vulnerability", "hardening_note"],
                    },
                    "file_path": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                    "evidence_snippet": {"type": "string"},
                    "analysis": {"type": "string"},
                    "remediation": {"type": "string"},
                    "semgrep_pattern": {"type": "string"},
                },
                "required": [
                    "title",
                    "category",
                    "cwe_id",
                    "severity",
                    "finding_kind",
                    "file_path",
                    "start_line",
                    "end_line",
                    "evidence_snippet",
                    "analysis",
                    "remediation",
                ],
            },
        },
    },
    "required": ["domain", "audited_units", "findings"],
}

DOMAINS = [
    {
        "task_id": "T-01",
        "domain": "auth-access",
        "role": "Auditor: Auth & Access Control",
        "playbook": "web_auth.md",
    },
    {
        "task_id": "T-02",
        "domain": "input-dataflow",
        "role": "Auditor: Input & Dataflow Sinks",
        "playbook": "dataflow_injection.md",
    },
    {
        "task_id": "T-03",
        "domain": "crypto-secrets",
        "role": "Auditor: Crypto & Secrets Hygiene",
        "playbook": "crypto_secrets.md",
    },
    {
        "task_id": "T-04",
        "domain": "container-config",
        "role": "Auditor: IaC, Container & CI/CD Hardening",
        "playbook": "cloud_iac_cicd.md",
    },
    {
        "task_id": "T-05",
        "domain": "ai-mcp-agentic",
        "role": "Auditor: AI, LLM, MCP & Agentic Security",
        "playbook": "ai_llm_mcp.md",
    },
]


def build_auditor_agent(spec: dict):
    playbook_text = load_playbook(spec["playbook"])
    cov_md, _ = format_domain_coverage_units(spec["domain"])
    prompt = f"""Perform a strictly defensive, read-only static source-code security audit.

Target directory: {target_dir}
Domain: {spec['domain']}

Assigned Domain Playbook:
{playbook_text}

Assigned Coverage Ledger Units (inspect EVERY unit listed below and report its completion in `audited_units`):
{cov_md}

Full Indexed Repository Assets (reference):
{asset_summary}

Rules:
1. Read the actual source and config files under `{target_dir}` using read_file for each assigned coverage unit.
2. Stay strictly defensive and static: do NOT run active probes, do NOT start servers,
   and do NOT generate exploit payloads or attack scripts.
3. Classify every finding as `finding_kind`: `"vulnerability"` (real unmitigated boundary flaw)
   or `"hardening_note"` (defense-in-depth improvement where primary controls hold).
4. Cite exact relative `file_path` (relative to `{target_dir}`), exact `start_line` and `end_line`,
   a verbatim `evidence_snippet`, root-cause `analysis`, and concrete `remediation`.
5. Report every assigned `unit_id` in `audited_units` with `audited`, `not_applicable`, or `deferred` plus concise notes.
6. Return the final structured JSON via `finish`.
"""
    return agent(
        prompt=prompt,
        schema=FINDING_LIST_SCHEMA,
        role=spec["role"],
        model=auditor_model,
        workspace="inherit",
    )


for d in DOMAINS:
    run_cli(
        "update-task",
        d["task_id"],
        "--run-id",
        run_id,
        "--domain",
        d["domain"],
        "--title",
        d["role"],
        "--owner",
        f"auditor-{d['domain']}",
        "--status",
        "in_progress",
    )

specialist_results = await parallel(DOMAINS, build_auditor_agent)

added_count = 0
valid_unit_ids = {u["unit_id"] for u in coverage_units}
for spec, res in zip(DOMAINS, specialist_results):
    worker_name = f"auditor-{spec['domain']}"
    for u_upd in res.get("audited_units", []):
        uid = u_upd.get("unit_id", "")
        if uid in valid_unit_ids:
            run_cli(
                "coverage",
                "update",
                uid,
                "--run-id",
                run_id,
                "--status",
                u_upd["status"],
                "--owner",
                worker_name,
                "--notes",
                u_upd.get("notes", ""),
            )

    for f in res.get("findings", []):
        out = run_cli(
            "add-finding",
            "--run-id",
            run_id,
            "--title",
            f["title"],
            "--category",
            f["category"],
            "--cwe",
            f["cwe_id"],
            "--owasp",
            f.get("owasp_ref", ""),
            "--severity",
            f["severity"],
            "--kind",
            f.get("finding_kind", "vulnerability"),
            "--file",
            f["file_path"],
            "--start-line",
            str(f["start_line"]),
            "--end-line",
            str(f["end_line"]),
            "--snippet",
            f["evidence_snippet"],
            "--analysis",
            f["analysis"],
            "--remediation",
            f["remediation"],
            "--author",
            worker_name,
            "--semgrep-pattern",
            f.get("semgrep_pattern", ""),
        )
        if out.get("created"):
            added_count += 1

    run_cli(
        "update-task",
        spec["task_id"],
        "--run-id",
        run_id,
        "--domain",
        spec["domain"],
        "--title",
        spec["role"],
        "--owner",
        worker_name,
        "--status",
        "done",
    )
    log(
        f"{worker_name} returned {len(res.get('findings', []))} finding(s) "
        f"and updated {len(res.get('audited_units', []))} coverage unit(s)"
    )

# ---------------------------------------------------------------------------
# Phase 2.5: Coverage Critic (Check for Unexamined High-Risk Surfaces)
# ---------------------------------------------------------------------------
phase("Phase 2.5: Coverage Ledger Critic")
remaining_cov = run_cli("coverage", "list", "--run-id", run_id, "--status", "pending").get("units", [])
stale_cov = run_cli("coverage", "list", "--run-id", run_id, "--status", "stale_needs_revalidation").get("units", [])
uncovered = remaining_cov + stale_cov
if uncovered:
    log(f"Coverage Critic inspecting {len(uncovered)} uncovered/stale ledger unit(s)")
    critic_prompt = f"""You are a defensive Coverage Critic auditing blind spots.

Target directory: {target_dir}

The following coverage ledger units were NOT marked audited by the specialist pass:
{json.dumps(uncovered[:20], indent=2)}

Inspect the highest-risk uncovered files/routes directly via `read_file`.
1. Submit any concrete static vulnerabilities missed by the first pass.
2. Mark each unit you inspect in `audited_units` (`audited` or `not_applicable`).
3. Stay strictly read-only and static (no active probing, no exploit payloads).
4. Return structured JSON via `finish`.
"""
    critic_res = await agent(
        prompt=critic_prompt,
        schema=FINDING_LIST_SCHEMA,
        role="Coverage Critic",
        model=auditor_model,
        workspace="inherit",
    )
    for u_upd in critic_res.get("audited_units", []):
        uid = u_upd.get("unit_id", "")
        if uid in valid_unit_ids:
            run_cli(
                "coverage",
                "update",
                uid,
                "--run-id",
                run_id,
                "--status",
                u_upd["status"],
                "--owner",
                "coverage-critic",
                "--notes",
                u_upd.get("notes", ""),
            )
    for f in critic_res.get("findings", []):
        out = run_cli(
            "add-finding",
            "--run-id",
            run_id,
            "--title",
            f["title"],
            "--category",
            f["category"],
            "--cwe",
            f["cwe_id"],
            "--owasp",
            f.get("owasp_ref", ""),
            "--severity",
            f["severity"],
            "--kind",
            f.get("finding_kind", "vulnerability"),
            "--file",
            f["file_path"],
            "--start-line",
            str(f["start_line"]),
            "--end-line",
            str(f["end_line"]),
            "--snippet",
            f["evidence_snippet"],
            "--analysis",
            f["analysis"],
            "--remediation",
            f["remediation"],
            "--author",
            "coverage-critic",
            "--semgrep-pattern",
            f.get("semgrep_pattern", ""),
        )
        if out.get("created"):
            added_count += 1
else:
    log("Coverage Critic: 100% of ledger units accounted for by specialists.")

# ---------------------------------------------------------------------------
# Phase 3: Independent Adversarial Static Verification (3-State Verdicts)
# ---------------------------------------------------------------------------
phase("Phase 3: Independent Adversarial Static Verification")
all_candidates = run_cli("list-findings", "--run-id", run_id, "--status", "candidate")
log(f"Total unique candidate findings queued for independent static verification: {len(all_candidates)}")

run_cli(
    "update-task",
    "T-06",
    "--run-id",
    run_id,
    "--domain",
    "static-verification",
    "--title",
    "Independent Adversarial Static Verification",
    "--owner",
    "static-verifier",
    "--status",
    "in_progress",
)

VERIFICATION_SCHEMA = {
    "type": "object",
    "properties": {
        "verdicts": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "finding_id": {"type": "string"},
                    "verdict": {
                        "type": "string",
                        "enum": ["verified", "needs_validation", "rejected"],
                    },
                    "finding_kind": {
                        "type": "string",
                        "enum": ["unchanged", "vulnerability", "hardening_note"],
                    },
                    "rationale": {"type": "string"},
                    "preconditions": {"type": "string"},
                    "mitigated_paths": {"type": "string"},
                    "existing_test_refs": {"type": "string"},
                    "unresolved_question": {"type": "string"},
                    "severity_override": {
                        "type": "string",
                        "enum": ["unchanged", "critical", "high", "medium", "low", "info"],
                    },
                },
                "required": ["finding_id", "verdict", "rationale"],
            },
        }
    },
    "required": ["verdicts"],
}

compact_candidates = [
    {
        "finding_id": c["finding_id"],
        "title": c["title"],
        "cwe_id": c["cwe_id"],
        "severity": c["severity"],
        "finding_kind": c.get("finding_kind", "vulnerability"),
        "file_path": c["file_path"],
        "start_line": c["start_line"],
        "end_line": c["end_line"],
        "author_worker": c["author_worker"],
        "analysis": c["analysis"],
        "reachability": json.loads(c.get("reachability_json") or "{}"),
    }
    for c in all_candidates
]

verifier_playbook = load_playbook("verifier_falsification.md")
verifier_prompt = f"""You are an independent adversarial defensive static security verifier.

Target directory: {target_dir}

Verification Playbook:
{verifier_playbook}

Candidate findings to challenge and verify:
{json.dumps(compact_candidates, indent=2)}

Instructions:
1. For EVERY candidate finding above, use `read_file` to inspect `{target_dir}/<file_path>`
   around `start_line`..`end_line` plus surrounding middleware, decorators, and helpers.
2. Stay strictly read-only and static (no live probing, no exploit generation).
3. Attempt to DISPROVE each candidate first. Choose:
   - `"verified"` ONLY when the unmitigated static flaw is directly observed in code
     (set `finding_kind` to `"vulnerability"` or `"hardening_note"`).
   - `"needs_validation"` when an exact external/deployment fact remains unresolved
     (provide a clear `unresolved_question`; severity is automatically unassigned).
   - `"rejected"` when mitigated, mischaracterized, unreachable/test-only, or duplicate.
4. Return a verdict for EVERY `finding_id` in the candidate list via `finish`.
"""

verified_n = 0
needs_val_n = 0
rejected_n = 0
if all_candidates:
    verification_result = await agent(
        prompt=verifier_prompt,
        schema=VERIFICATION_SCHEMA,
        role="Independent Static Verifier",
        model=verifier_model,
        workspace="inherit",
    )

    for v in verification_result.get("verdicts", []):
        cli_cmd = [
            "verify-finding",
            v["finding_id"],
            "--run-id",
            run_id,
            "--verdict",
            v["verdict"],
            "--verifier",
            "static-verifier",
            "--rationale",
            v["rationale"],
        ]
        sev_ov = v.get("severity_override", "")
        if v["verdict"] != "needs_validation" and sev_ov and sev_ov != "unchanged":
            cli_cmd.extend(["--severity", sev_ov])
        kind_ov = v.get("finding_kind", "")
        if kind_ov and kind_ov != "unchanged":
            cli_cmd.extend(["--kind", kind_ov])
        if v.get("preconditions"):
            cli_cmd.extend(["--preconditions", v["preconditions"]])
        if v.get("mitigated_paths"):
            cli_cmd.extend(["--mitigated-paths", v["mitigated_paths"]])
        if v.get("existing_test_refs"):
            cli_cmd.extend(["--existing-test-refs", v["existing_test_refs"]])
        if v["verdict"] == "needs_validation" and v.get("unresolved_question"):
            cli_cmd.extend(["--unresolved-question", v["unresolved_question"]])
        run_cli(*cli_cmd)
        if v["verdict"] == "verified":
            verified_n += 1
        elif v["verdict"] == "needs_validation":
            needs_val_n += 1
        else:
            rejected_n += 1

run_cli(
    "update-task",
    "T-06",
    "--run-id",
    run_id,
    "--domain",
    "static-verification",
    "--title",
    "Independent Adversarial Static Verification",
    "--owner",
    "static-verifier",
    "--status",
    "done",
)

# ---------------------------------------------------------------------------
# Phase 4: Deterministic Pre-Export Validation & Report Export
# ---------------------------------------------------------------------------
phase("Phase 4: Validate Run & Export Reports")
validation_info = run_cli("validate-run", "--run-id", run_id, allow_nonzero=True)
export_info = run_cli("export", "--run-id", run_id, "--out", str(output_dir))
final_summary = run_cli("status", "--run-id", run_id)

log(
    f"Audit complete ({run_id}): verified={verified_n}, needs_validation={needs_val_n}, "
    f"rejected={rejected_n}, new_from_llm={added_count}, "
    f"validation_passed={validation_info.get('passed')}"
)
print(
    json.dumps(
        {
            "run_id": run_id,
            "validation": validation_info,
            "summary": final_summary,
            "exports": export_info["exports"],
        },
        indent=2,
    )
)
