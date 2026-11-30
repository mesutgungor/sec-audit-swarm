"""CLI for managing the Defensive Audit Swarm blackboard and exports."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sec_audit.ai_mcp_sast import (
    diff_mcp_tool_manifests,
    extract_mcp_tool_manifest,
    extract_mcp_tool_manifest_at_git_ref,
)
from sec_audit.blackboard import AuditBlackboard
from sec_audit.compliance_threat_model import (
    analyze_threat_model,
    build_threat_model_and_compliance_markdown,
)
from sec_audit.file_grouping import build_semantic_file_groups
from sec_audit.git_diff import compute_diff_scope, evaluate_policy_gate
from sec_audit.mcp_server import run_mcp_server
from sec_audit.pqc_cbom import (
    export_pqc_readiness_markdown,
    generate_cyclonedx_cbom,
    scan_pqc_readiness,
)
from sec_audit.patch_verifier import verify_remediation_bundle
from sec_audit.pr_review import export_pr_review
from sec_audit.reachability import RepoCallGraphIndex
from sec_audit.remediation import write_remediation_bundle
from sec_audit.rule_router import inspect_file_rules
from sec_audit.run_validator import validate_audit_run
from sec_audit.sarif_export import export_all
from sec_audit.static_preflight import run_static_preflight

DEFAULT_DB = "audit_state/blackboard.db"


def _resolve_run_id(board: AuditBlackboard, run_id: str | None) -> str:
    if run_id:
        return run_id
    latest = board.get_latest_run()
    if not latest:
        raise SystemExit("No audit run found in blackboard. Run `init <target_dir>` first.")
    return latest.run_id


def cmd_init(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    target = Path(args.target_dir).resolve()
    if not target.exists() or not target.is_dir():
        print(f"Error: target directory does not exist: {target}", file=sys.stderr)
        return 2
    run = board.create_run(target, run_id=args.run_id)
    preflight = run_static_preflight(
        board,
        run.run_id,
        target,
        enable_external_scanners=not args.no_external_scanners,
        enable_iac_scanners=not args.no_iac_scanners,
        enable_sca_scanners=not args.no_sca_scanners,
        semgrep_configs=args.semgrep_config or None,
        sast_engine=args.sast_engine,
        taint_intrafile=not args.no_taint_intrafile,
        since_ref=args.since,
        resume_from=args.resume_from,
    )
    print(
        json.dumps(
            {
                "run_id": run.run_id,
                "target_dir": run.target_dir,
                "db": str(board.db_path),
                "files_indexed": preflight.files_indexed,
                "routes_found": len(preflight.routes_found),
                "coverage_units_seeded": preflight.coverage_units_seeded,
                "resume_stats": preflight.resume_stats,
                "preflight_candidates": preflight.candidate_ids,
                "ignored_findings_count": preflight.ignored_findings_count,
                "policy_filtered_count": preflight.policy_filtered_count,
                "diff_filtered_count": preflight.diff_filtered_count,
                "diff_changed_files": preflight.diff_changed_files,
                "external_scanners": preflight.external_scanners,
            },
            indent=2,
        )
    )
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    print(json.dumps(board.summary(run_id), indent=2))
    return 0


def cmd_list_assets(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    print(json.dumps(board.list_assets(run_id, asset_type=args.asset_type), indent=2))
    return 0


def cmd_list_findings(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    print(json.dumps(board.list_findings(run_id, status=args.status), indent=2))
    return 0


def cmd_add_finding(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    fid, created = board.add_finding(
        run_id,
        title=args.title,
        category=args.category,
        cwe_id=args.cwe,
        owasp_ref=args.owasp,
        severity=args.severity,
        file_path=args.file,
        start_line=args.start_line,
        end_line=args.end_line,
        evidence_snippet=args.snippet,
        analysis=args.analysis,
        remediation=args.remediation,
        author_worker=args.author,
        semgrep_pattern=args.semgrep_pattern,
        finding_kind=args.kind,
    )
    print(json.dumps({"finding_id": fid, "created": created, "run_id": run_id}, indent=2))
    return 0


def cmd_verify_finding(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    updated = board.verify_finding(
        run_id,
        args.finding_id,
        verdict=args.verdict,
        verifier_worker=args.verifier,
        rationale=args.rationale,
        severity_override=args.severity,
        remediation_override=args.remediation,
        finding_kind_override=args.kind,
        unresolved_question=args.unresolved_question,
        verification_tier=args.verification_tier,
        preconditions=args.preconditions,
        mitigated_paths=args.mitigated_paths,
        existing_test_refs=args.existing_test_refs,
    )
    print(json.dumps(updated, indent=2))
    return 0


def cmd_update_task(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    board.upsert_task(
        run_id,
        task_id=args.task_id,
        domain=args.domain,
        title=args.title,
        owner=args.owner,
        status=args.status,
    )
    print(json.dumps({"task_id": args.task_id, "status": args.status, "owner": args.owner}, indent=2))
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    paths = export_all(board, run_id, args.out)
    print(json.dumps({"run_id": run_id, "exports": paths}, indent=2))
    return 0


def cmd_reachability(args: argparse.Namespace) -> int:
    target = Path(args.target_dir).resolve()
    if not target.exists() or not target.is_dir():
        print(f"Error: target directory does not exist: {target}", file=sys.stderr)
        return 2
    index = RepoCallGraphIndex(target)
    results = [index.check_package(pkg).to_dict() for pkg in args.packages]
    print(json.dumps({"target_dir": str(target), "packages": results}, indent=2))
    return 0


def cmd_save_remediations(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    summary = board.summary(run_id)
    raw = Path(args.input).read_text(encoding="utf-8")
    payload = json.loads(raw)
    items = payload.get("remediations", payload) if isinstance(payload, dict) else payload
    result = write_remediation_bundle(
        output_dir=args.out,
        run_id=run_id,
        target_dir=summary["run"]["target_dir"],
        remediations=items,
    )
    print(json.dumps({"run_id": run_id, **result}, indent=2))
    return 0


def cmd_verify_remediations(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    summary = board.summary(run_id)
    report = verify_remediation_bundle(
        target_dir=summary["run"]["target_dir"],
        output_dir=args.out,
        run_sast_recheck=not args.no_sast_recheck,
    )
    print(json.dumps({"run_id": run_id, **report}, indent=2))
    return 0


def cmd_gate(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    verified = board.list_findings(run_id, status="verified")
    fail_list = [s.strip() for s in args.fail_on.split(",") if s.strip()]
    gate = evaluate_policy_gate(
        verified,
        fail_list,
        include_hardening_notes=args.include_hardening_notes,
    )
    print(json.dumps({"run_id": run_id, **gate}, indent=2))
    return 0 if gate["passed"] else 1


def cmd_coverage(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    if args.cov_action == "list":
        units = board.list_coverage_units(run_id, domain=args.domain, status=args.status)
        summary = board.summary(run_id)["coverage_ledger"]
        print(json.dumps({"run_id": run_id, "summary": summary, "units": units}, indent=2))
        return 0
    if args.cov_action == "update":
        updated = board.update_coverage_unit(
            run_id,
            args.unit_id,
            status=args.status,
            owner=args.owner,
            notes=args.notes,
        )
        print(json.dumps(updated, indent=2))
        return 0
    return 2


def cmd_validate_run(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    report = validate_audit_run(
        board,
        run_id,
        require_full_coverage=args.require_full_coverage,
        fail_on_unreviewed_candidates=args.fail_on_candidates,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


def cmd_rules_check(args: argparse.Namespace) -> int:
    target = Path(args.target_dir).resolve()
    if not target.exists() or not target.is_dir():
        print(f"Error: target directory does not exist: {target}", file=sys.stderr)
        return 2
    report = inspect_file_rules(target, args.file_path)
    print(json.dumps(report, indent=2))
    return 0


def cmd_group_files(args: argparse.Namespace) -> int:
    target = Path(args.target_dir).resolve()
    if not target.exists() or not target.is_dir():
        print(f"Error: target directory does not exist: {target}", file=sys.stderr)
        return 2
    only_files: set[str] | None = None
    if args.since:
        scope = compute_diff_scope(target, args.since)
        only_files = set(scope.changed_files.keys())
    domains_filter = {args.domain} if args.domain else None
    plan = build_semantic_file_groups(
        target,
        max_tokens_per_group=args.max_tokens,
        max_files_per_group=args.max_files,
        only_files=only_files,
        domains_filter=domains_filter,
    )
    print(json.dumps(plan, indent=2))
    return 0


def cmd_pr_review(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    result = export_pr_review(
        board,
        run_id,
        args.out,
        base_ref=args.base_ref,
        status=args.status,
    )
    print(json.dumps(result, indent=2))
    return 0


def cmd_mcp_server(args: argparse.Namespace) -> int:
    return run_mcp_server(default_db=args.db)


def cmd_register_worker(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    if args.list_workers:
        workers = board.list_workers(run_id, role=args.role)
        print(json.dumps({"run_id": run_id, "workers": workers}, indent=2))
        return 0
    if not args.worker or not args.role:
        print("Error: --worker and --role are required unless --list is set.", file=sys.stderr)
        return 2
    worker = board.register_worker(
        run_id,
        worker_name=args.worker,
        role=args.role,
        model=args.model,
    )
    print(json.dumps(worker, indent=2))
    return 0


def cmd_pqc_check(args: argparse.Namespace) -> int:
    target = Path(args.target_dir).resolve()
    if not target.exists() or not target.is_dir():
        print(f"Error: target directory does not exist: {target}", file=sys.stderr)
        return 2
    report = scan_pqc_readiness(
        target,
        enable_cbomkit=not args.no_cbomkit,
        include_tests=args.include_tests,
    )
    outputs: dict[str, str] = {}
    if args.out:
        out_dir = Path(args.out).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        cbom_path = generate_cyclonedx_cbom(target, out_dir / "cbom.cdx.json", pqc_report=report)
        md_path = export_pqc_readiness_markdown(report, out_dir / "pqc_readiness.md")
        outputs = {"cbom_cyclonedx": str(cbom_path), "pqc_readiness_markdown": str(md_path)}
    payload = {k: v for k, v in report.items() if k != "cbomkit_components"}
    if outputs:
        payload["outputs"] = outputs
    print(json.dumps(payload, indent=2))
    return 0


def cmd_threat_model(args: argparse.Namespace) -> int:
    board = AuditBlackboard(args.db)
    run_id = _resolve_run_id(board, args.run_id)
    summary = board.summary(run_id)
    assets = board.list_assets(run_id)
    verified = board.list_findings(run_id, status="verified")
    report = analyze_threat_model(
        summary,
        assets,
        verified,
        force_ai_threat_model=args.force_ai_tm,
    )
    if args.out:
        out_dir = Path(args.out).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        md_path = out_dir / "threat_model_and_compliance.md"
        md_path.write_text(
            build_threat_model_and_compliance_markdown(
                summary,
                assets,
                verified,
                force_ai_threat_model=args.force_ai_tm,
            ),
            encoding="utf-8",
        )
        report["markdown_path"] = str(md_path)
    print(json.dumps(report, indent=2))
    return 0


def cmd_mcp_pin(args: argparse.Namespace) -> int:
    target = Path(args.target_dir).resolve()
    if not target.exists() or not target.is_dir():
        print(f"Error: target directory does not exist: {target}", file=sys.stderr)
        return 2
    current = extract_mcp_tool_manifest(target)
    if args.write_lockfile:
        lock_out = Path(args.write_lockfile).resolve()
        lock_out.parent.mkdir(parents=True, exist_ok=True)
        lock_out.write_text(json.dumps(current, indent=2), encoding="utf-8")
        print(json.dumps({"lockfile_written": str(lock_out), **current}, indent=2))
        return 0
    if args.lockfile:
        lock_path = Path(args.lockfile).resolve()
        if not lock_path.is_file():
            print(f"Error: lockfile does not exist: {lock_path}", file=sys.stderr)
            return 2
        baseline = json.loads(lock_path.read_text(encoding="utf-8"))
        diff = diff_mcp_tool_manifests(baseline, current)
        print(json.dumps({"mode": "lockfile", "lockfile": str(lock_path), **diff}, indent=2))
        return 1 if (args.fail_on_drift and diff["drift_detected"]) else 0
    if args.base_ref:
        baseline = extract_mcp_tool_manifest_at_git_ref(target, args.base_ref)
        diff = diff_mcp_tool_manifests(baseline, current)
        print(json.dumps({"mode": "git_ref", "base_ref": args.base_ref, **diff}, indent=2))
        return 1 if (args.fail_on_drift and diff["drift_detected"]) else 0
    print(json.dumps(current, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m sec_audit",
        description="Structured blackboard CLI for Antigravity Defensive Code-Audit Swarms.",
    )
    parser.add_argument("--db", default=DEFAULT_DB, help=f"SQLite blackboard path (default: {DEFAULT_DB})")
    parser.add_argument("--run-id", default=None, help="Explicit audit run ID (defaults to latest run)")

    # Allow --db and --run-id after subcommands as well without clobbering top-level values.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    common.add_argument("--run-id", default=argparse.SUPPRESS, help=argparse.SUPPRESS)

    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", parents=[common], help="Initialize an audit run and run deterministic static preflight")
    p_init.add_argument("target_dir", help="Local repository directory to statically audit")
    p_init.add_argument(
        "--no-external-scanners",
        action="store_true",
        help="Skip invoking local Bandit, Semgrep, Trivy, Checkov, and OSV-Scanner binaries during preflight",
    )
    p_init.add_argument(
        "--no-iac-scanners",
        action="store_true",
        help="Skip invoking local Trivy and Checkov IaC scanners during preflight",
    )
    p_init.add_argument(
        "--no-sca-scanners",
        action="store_true",
        help="Skip invoking local Trivy and OSV-Scanner SCA dependency vulnerability scanners during preflight",
    )
    p_init.add_argument(
        "--semgrep-config",
        action="append",
        default=[],
        help="Additional/custom OpenGrep/Semgrep config path or ruleset (repeatable; defaults to repo-aware bundled offline rules)",
    )
    p_init.add_argument(
        "--sast-engine",
        default="auto",
        choices=["auto", "opengrep", "semgrep"],
        help="Pattern/taint SAST engine: auto prefers opengrep (with --taint-intrafile) and falls back to semgrep (default: auto)",
    )
    p_init.add_argument(
        "--no-taint-intrafile",
        action="store_true",
        help="Disable OpenGrep --taint-intrafile cross-function taint analysis",
    )
    p_init.add_argument(
        "--since",
        default=None,
        help="Optional git ref (e.g., HEAD~1, main) to scope candidate findings strictly to modified lines/files",
    )
    p_init.add_argument(
        "--resume-from",
        default=None,
        help="Optional prior run_id in the same blackboard DB to carry forward unchanged coverage units and finalized verdicts",
    )
    p_init.set_defaults(func=cmd_init)

    p_status = sub.add_parser("status", parents=[common], help="Show compact blackboard summary")
    p_status.set_defaults(func=cmd_status)

    p_assets = sub.add_parser("list-assets", parents=[common], help="List indexed repository files, configs, and routes")
    p_assets.add_argument("--type", dest="asset_type", default=None, help="Filter by asset_type (source_file, config_file, route)")
    p_assets.set_defaults(func=cmd_list_assets)

    p_list = sub.add_parser("list-findings", parents=[common], help="List findings from the blackboard")
    p_list.add_argument("--status", default=None, choices=["candidate", "verified", "needs_validation", "rejected"])
    p_list.set_defaults(func=cmd_list_findings)

    p_add = sub.add_parser("add-finding", parents=[common], help="Submit a candidate static finding")
    p_add.add_argument("--title", required=True)
    p_add.add_argument("--category", required=True)
    p_add.add_argument("--cwe", required=True)
    p_add.add_argument("--owasp", default="")
    p_add.add_argument("--severity", required=True, choices=["critical", "high", "medium", "low", "info"])
    p_add.add_argument("--kind", default="vulnerability", choices=["vulnerability", "hardening_note"])
    p_add.add_argument("--file", required=True)
    p_add.add_argument("--start-line", type=int, required=True)
    p_add.add_argument("--end-line", type=int, default=None)
    p_add.add_argument("--snippet", required=True)
    p_add.add_argument("--analysis", required=True)
    p_add.add_argument("--remediation", required=True)
    p_add.add_argument("--author", required=True)
    p_add.add_argument("--semgrep-pattern", default="")
    p_add.set_defaults(func=cmd_add_finding)

    p_ver = sub.add_parser("verify-finding", parents=[common], help="Independently verify, mark needs_validation, or reject a candidate finding")
    p_ver.add_argument("finding_id")
    p_ver.add_argument("--verdict", required=True, choices=["verified", "needs_validation", "rejected"])
    p_ver.add_argument("--verifier", required=True)
    p_ver.add_argument("--rationale", required=True)
    p_ver.add_argument("--severity", default=None, choices=["critical", "high", "medium", "low", "info"])
    p_ver.add_argument("--kind", default=None, choices=["vulnerability", "hardening_note"])
    p_ver.add_argument("--verification-tier", default=None, choices=["static_verified", "runtime_reproduced"], help="Verification depth tier (default: static_verified)")
    p_ver.add_argument("--preconditions", default=None, help="Required privilege, config, or timing preconditions")
    p_ver.add_argument("--mitigated-paths", default=None, help="Sibling entry paths confirmed mitigated (partial-mitigation scope)")
    p_ver.add_argument("--existing-test-refs", default=None, help="Existing repository tests referencing the affected symbol/behavior")
    p_ver.add_argument("--unresolved-question", default=None, help="Exact unresolved fact when verdict is needs_validation")
    p_ver.add_argument("--remediation", default=None)
    p_ver.set_defaults(func=cmd_verify_finding)

    p_task = sub.add_parser("update-task", parents=[common], help="Update a specialist task status on the blackboard")
    p_task.add_argument("task_id")
    p_task.add_argument("--domain", required=True)
    p_task.add_argument("--title", required=True)
    p_task.add_argument("--owner", default="")
    p_task.add_argument("--status", required=True, choices=["pending", "in_progress", "done", "skipped"])
    p_task.set_defaults(func=cmd_update_task)

    p_exp = sub.add_parser("export", parents=[common], help="Export verified findings to SARIF 2.1.0, Markdown, and Semgrep rules")
    p_exp.add_argument("--out", default="audit_state", help="Output directory (default: audit_state)")
    p_exp.set_defaults(func=cmd_export)

    p_reach = sub.add_parser("reachability", parents=[common], help="Check first-party import and call-site reachability for packages")
    p_reach.add_argument("target_dir", help="Local repository directory to index")
    p_reach.add_argument("packages", nargs="+", help="Package names to evaluate for first-party reachability")
    p_reach.set_defaults(func=cmd_reachability)

    p_rem = sub.add_parser("save-remediations", parents=[common], help="Persist defensive patch diffs and AST-validated invariant unit tests")
    p_rem.add_argument("--input", required=True, help="JSON file containing remediation items")
    p_rem.add_argument("--out", default="audit_state", help="Output directory (default: audit_state)")
    p_rem.set_defaults(func=cmd_save_remediations)

    p_vrem = sub.add_parser("verify-remediations", parents=[common], help="Verify generated patches and invariant tests in an isolated temp worktree")
    p_vrem.add_argument("--out", default="audit_state", help="Output directory containing remediations/ (default: audit_state)")
    p_vrem.add_argument("--no-sast-recheck", action="store_true", help="Skip re-running built-in static preflight on patched file")
    p_vrem.set_defaults(func=cmd_verify_remediations)

    p_gate = sub.add_parser("gate", parents=[common], help="Evaluate CI policy gate against verified findings (exits 1 on violation)")
    p_gate.add_argument("--fail-on", default="critical,high", help="Comma-separated severities that fail the gate (default: critical,high)")
    p_gate.add_argument("--include-hardening-notes", action="store_true", help="Also block CI on defense-in-depth hardening_note findings")
    p_gate.set_defaults(func=cmd_gate)

    p_cov = sub.add_parser("coverage", parents=[common], help="Inspect or update the audit coverage ledger")
    cov_sub = p_cov.add_subparsers(dest="cov_action", required=True)
    p_cov_list = cov_sub.add_parser("list", parents=[common], help="List coverage ledger units")
    p_cov_list.add_argument("--domain", default=None)
    p_cov_list.add_argument(
        "--status",
        default=None,
        choices=["pending", "audited", "not_applicable", "deferred", "stale_needs_revalidation"],
    )
    p_cov_list.set_defaults(func=cmd_coverage)
    p_cov_upd = cov_sub.add_parser("update", parents=[common], help="Update a coverage ledger unit status")
    p_cov_upd.add_argument("unit_id")
    p_cov_upd.add_argument(
        "--status",
        required=True,
        choices=["pending", "audited", "not_applicable", "deferred", "stale_needs_revalidation"],
    )
    p_cov_upd.add_argument("--owner", default="")
    p_cov_upd.add_argument("--notes", default="")
    p_cov_upd.set_defaults(func=cmd_coverage)

    p_val = sub.add_parser("validate-run", parents=[common], help="Deterministically validate findings, disk line bounds, SoD, and coverage ledger integrity")
    p_val.add_argument("--require-full-coverage", action="store_true", help="Treat pending/stale coverage ledger units as errors")
    p_val.add_argument("--fail-on-candidates", action="store_true", help="Treat unreviewed candidate findings as errors")
    p_val.set_defaults(func=cmd_validate_run)

    p_rchk = sub.add_parser("rules-check", parents=[common], help="Explain which scanners, Semgrep rules, custom repo rules, and ignores apply to a file")
    p_rchk.add_argument("target_dir", help="Local repository root directory")
    p_rchk.add_argument("file_path", help="Relative or absolute path of the file to inspect")
    p_rchk.set_defaults(func=cmd_rules_check)

    p_grp = sub.add_parser("group-files", parents=[common], help="Build token-bounded semantic file groups by security domain and import coupling")
    p_grp.add_argument("target_dir", help="Local repository root directory")
    p_grp.add_argument("--max-tokens", type=int, default=12000, help="Max estimated tokens per group (default: 12000)")
    p_grp.add_argument("--max-files", type=int, default=12, help="Max files per group (default: 12)")
    p_grp.add_argument("--domain", default=None, help="Filter to a single specialist domain")
    p_grp.add_argument("--since", default=None, help="Optional git ref to group only modified/untracked files")
    p_grp.set_defaults(func=cmd_group_files)

    p_pr = sub.add_parser("pr-review", parents=[common], help="Export diff-hunk-anchored GitHub PR Review JSON, GitLab MR Discussions JSON, and Markdown summary")
    p_pr.add_argument("--out", default="audit_state", help="Output directory (default: audit_state)")
    p_pr.add_argument("--base-ref", default=None, help="Git base ref for diff hunk anchoring (default: HEAD working tree diff)")
    p_pr.add_argument("--status", default="verified", choices=["verified", "candidate", "all"], help="Finding status to include (default: verified)")
    p_pr.set_defaults(func=cmd_pr_review)

    p_mcp = sub.add_parser("mcp-server", parents=[common], help="Start the stdio Model Context Protocol (MCP) server exposing defensive sec_audit tools")
    p_mcp.set_defaults(func=cmd_mcp_server)

    p_wrk = sub.add_parser("register-worker", parents=[common], help="Register a worker's immutable role (auditor|verifier|coordinator) or list registered workers")
    p_wrk.add_argument("--worker", default=None, help="Worker name (e.g. cms-auth, cms-verifier-1)")
    p_wrk.add_argument("--role", default=None, choices=["auditor", "verifier", "coordinator"], help="Immutable role for this audit run")
    p_wrk.add_argument("--model", default="", help="Optional model identifier for audit trail")
    p_wrk.add_argument("--list", dest="list_workers", action="store_true", help="List registered workers for the run")
    p_wrk.set_defaults(func=cmd_register_worker)

    p_pqc = sub.add_parser("pqc-check", parents=[common], help="Scan a repository for Post-Quantum Cryptography (PQC) readiness and generate a CycloneDX 1.6 CBOM")
    p_pqc.add_argument("target_dir", help="Local repository root directory")
    p_pqc.add_argument("--out", default=None, help="Optional output directory to write cbom.cdx.json and pqc_readiness.md")
    p_pqc.add_argument("--no-cbomkit", action="store_true", help="Skip optional local cbomkit-theia CLI auto-detection")
    p_pqc.add_argument("--include-tests", action="store_true", help="Include test and fixture directories in PQC scan")
    p_pqc.set_defaults(func=cmd_pqc_check)

    p_tm = sub.add_parser("threat-model", parents=[common], help="Run STRIDE + conditional Agentic AI/MCP (CSA MAESTRO, OWASP Agentic, MITRE ATLAS, NIST AI RMF) threat modeling")
    p_tm.add_argument("--out", default=None, help="Optional output directory to write threat_model_and_compliance.md")
    p_tm.add_argument("--force-ai-tm", action="store_true", help="Include CSA MAESTRO / OWASP Agentic / MITRE ATLAS even if no AI/MCP surface is auto-detected")
    p_tm.set_defaults(func=cmd_threat_model)

    p_pin = sub.add_parser("mcp-pin", parents=[common], help="Extract SHA-256 fingerprints of MCP tool schemas and detect silent rug-pull drift against a lockfile or git ref")
    p_pin.add_argument("target_dir", help="Local repository root directory")
    p_pin.add_argument("--write-lockfile", default=None, help="Write canonical MCP tool schema lockfile JSON")
    p_pin.add_argument("--lockfile", default=None, help="Verify current MCP tool schemas against an existing lockfile JSON")
    p_pin.add_argument("--base-ref", default=None, help="Diff current MCP tool schemas against a historical git ref (e.g., main, HEAD~1)")
    p_pin.add_argument("--fail-on-drift", action="store_true", help="Exit 1 if any MCP tool description or schema drifted")
    p_pin.set_defaults(func=cmd_mcp_pin)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
