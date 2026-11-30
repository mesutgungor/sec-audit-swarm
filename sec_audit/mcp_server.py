"""Zero-dependency Stdio Model Context Protocol (MCP) Server for `sec_audit`.

Exposes strictly defensive, offline static security analysis tools over JSON-RPC 2.0
stdio transport (MCP protocol version `2024-11-05`) so any MCP-compatible IDE or
coding agent (Antigravity, Claude Code, Cursor, VS Code) can invoke `sec_audit`
directly without shell glue.

Run via:
    python3 -m sec_audit mcp-server
    python3 -m sec_audit.mcp_server
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from sec_audit import __version__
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
from sec_audit.git_diff import evaluate_policy_gate
from sec_audit.pqc_cbom import (
    export_pqc_readiness_markdown,
    generate_cyclonedx_cbom,
    scan_pqc_readiness,
)
from sec_audit.pr_review import export_pr_review
from sec_audit.reachability import RepoCallGraphIndex
from sec_audit.rule_router import inspect_file_rules
from sec_audit.run_validator import validate_audit_run
from sec_audit.sarif_export import export_all
from sec_audit.static_preflight import run_static_preflight

MCP_PROTOCOL_VERSION = "2024-11-05"
DEFAULT_DB = "audit_state/blackboard.db"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "sec_audit_scan",
        "description": (
            "Run an offline defensive static preflight security scan (SAST, IaC, SCA, AI/MCP, "
            "CI/CD, OpenAPI, custom repo rules) on a local repository and populate the SQLite blackboard."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string", "description": "Path to the local repository to scan"},
                "db": {"type": "string", "description": f"Blackboard SQLite path (default: {DEFAULT_DB})"},
                "since": {"type": "string", "description": "Optional git ref (e.g. main, HEAD~1) for diff-scoped scanning"},
                "resume_from": {"type": "string", "description": "Optional prior run_id to carry forward unchanged coverage units and finalized verdicts"},
                "enable_external_scanners": {"type": "boolean", "description": "Run local external binaries like opengrep/semgrep/bandit/trivy (default: true)"},
                "enable_iac_scanners": {"type": "boolean", "description": "Run Trivy/Checkov IaC scans (default: true)"},
                "enable_sca_scanners": {"type": "boolean", "description": "Run Trivy/OSV SCA scans with reachability (default: true)"},
                "sast_engine": {
                    "type": "string",
                    "enum": ["auto", "opengrep", "semgrep"],
                    "description": "Pattern/taint SAST engine: auto prefers opengrep (--taint-intrafile) and falls back to semgrep",
                },
                "taint_intrafile": {"type": "boolean", "description": "Enable OpenGrep --taint-intrafile cross-function taint analysis (default: true)"},
            },
            "required": ["target_dir"],
        },
    },
    {
        "name": "sec_audit_rules_check",
        "description": (
            "Explain deterministically which scanners, Semgrep baseline/AI rules, custom repo rules "
            "(.sec-audit-rules.json), severity overrides, and .sec-audit-ignore entries apply to a file and why."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string", "description": "Repository root directory"},
                "file_path": {"type": "string", "description": "Relative or absolute path to inspect"},
            },
            "required": ["target_dir", "file_path"],
        },
    },
    {
        "name": "sec_audit_group_files",
        "description": (
            "Group repository files into cohesive, token-bounded semantic audit bundles by security domain "
            "and import/directory coupling."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string", "description": "Repository root directory"},
                "max_tokens_per_group": {"type": "integer", "description": "Token budget per bundle (default: 12000)"},
                "max_files_per_group": {"type": "integer", "description": "Max files per bundle (default: 12)"},
                "domain": {"type": "string", "description": "Optional single domain filter (auth-access, input-dataflow, crypto-secrets, container-config, ai-mcp-agentic)"},
            },
            "required": ["target_dir"],
        },
    },
    {
        "name": "sec_audit_reachability",
        "description": (
            "Check first-party static import and call-site reachability for dependency packages across Python, JS/TS, and Go."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string", "description": "Repository root directory"},
                "packages": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Dependency package names to check",
                },
            },
            "required": ["target_dir", "packages"],
        },
    },
    {
        "name": "sec_audit_list_findings",
        "description": "List findings from a `sec_audit` SQLite blackboard run (optionally filtered by status).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string", "description": f"Blackboard SQLite path (default: {DEFAULT_DB})"},
                "run_id": {"type": "string", "description": "Audit run ID (defaults to latest run)"},
                "status": {
                    "type": "string",
                    "enum": ["candidate", "verified", "needs_validation", "rejected"],
                    "description": "Optional finding status filter",
                },
            },
        },
    },
    {
        "name": "sec_audit_pr_review",
        "description": (
            "Anchor findings against Git diff hunks, auto-correct minor line drift, and export GitHub PR Review JSON, "
            "GitLab MR Discussions JSON, and Markdown PR summary."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string", "description": f"Blackboard SQLite path (default: {DEFAULT_DB})"},
                "run_id": {"type": "string", "description": "Audit run ID (defaults to latest run)"},
                "out": {"type": "string", "description": "Output directory (default: audit_state)"},
                "base_ref": {"type": "string", "description": "Git base ref for diff hunk anchoring (default: HEAD)"},
                "status": {
                    "type": "string",
                    "enum": ["verified", "candidate", "all"],
                    "description": "Finding status to include (default: verified)",
                },
            },
        },
    },
    {
        "name": "sec_audit_export",
        "description": (
            "Export verified findings to SARIF 2.1.0, Markdown report, custom Semgrep YAML rules, "
            "Threat Model/Compliance Matrix, and CycloneDX SBOM."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string", "description": f"Blackboard SQLite path (default: {DEFAULT_DB})"},
                "run_id": {"type": "string", "description": "Audit run ID (defaults to latest run)"},
                "out": {"type": "string", "description": "Output directory (default: audit_state)"},
            },
        },
    },
    {
        "name": "sec_audit_gate",
        "description": "Evaluate CI security policy gate against verified findings for a blackboard run.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string", "description": f"Blackboard SQLite path (default: {DEFAULT_DB})"},
                "run_id": {"type": "string", "description": "Audit run ID (defaults to latest run)"},
                "fail_on": {
                    "type": "string",
                    "description": "Comma-separated blocking severities (default: critical,high)",
                },
                "include_hardening_notes": {
                    "type": "boolean",
                    "description": "Also block on defense-in-depth hardening_note findings (default: false)",
                },
            },
        },
    },
    {
        "name": "sec_audit_coverage_ledger",
        "description": "List semantic file groups and route coverage ledger units and completion percentage for an audit run.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string", "description": f"Blackboard SQLite path (default: {DEFAULT_DB})"},
                "run_id": {"type": "string", "description": "Audit run ID (defaults to latest run)"},
                "domain": {"type": "string", "description": "Optional specialist domain filter"},
                "status": {
                    "type": "string",
                    "enum": ["pending", "audited", "not_applicable", "deferred", "stale_needs_revalidation"],
                    "description": "Optional coverage status filter",
                },
            },
        },
    },
    {
        "name": "sec_audit_validate_run",
        "description": (
            "Deterministically validate an audit run: verifies disk file/line bounds, separation of duties, "
            "needs_validation severity rules, and coverage ledger integrity."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string", "description": f"Blackboard SQLite path (default: {DEFAULT_DB})"},
                "run_id": {"type": "string", "description": "Audit run ID (defaults to latest run)"},
                "require_full_coverage": {"type": "boolean", "description": "Fail validation if pending/stale coverage units remain"},
                "fail_on_unreviewed_candidates": {"type": "boolean", "description": "Fail validation if unreviewed candidates remain"},
            },
        },
    },
    {
        "name": "sec_audit_pqc_check",
        "description": (
            "Scan a local repository for Post-Quantum Cryptography (PQC) readiness (NIST FIPS 203/204/205), "
            "classify Shor-vulnerable / Grover-weakened / PQC-ready primitives, and optionally export a "
            "CycloneDX 1.6 CBOM (cbom.cdx.json) and Markdown report."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string", "description": "Repository root directory"},
                "out": {"type": "string", "description": "Optional output directory to write cbom.cdx.json and pqc_readiness.md"},
                "enable_cbomkit": {"type": "boolean", "description": "Auto-detect optional local cbomkit-theia CLI (default: true)"},
                "include_tests": {"type": "boolean", "description": "Include test/fixture directories (default: false)"},
            },
            "required": ["target_dir"],
        },
    },
    {
        "name": "sec_audit_threat_model",
        "description": (
            "Generate a STRIDE threat model and multi-framework compliance crosswalk for an audit run, "
            "automatically activating CSA MAESTRO (7-layer), OWASP Agentic AI (ASI01-ASI10), MITRE ATLAS, "
            "and NIST AI RMF when the repository is an Agentic AI app or MCP server/client."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "db": {"type": "string", "description": f"Blackboard SQLite path (default: {DEFAULT_DB})"},
                "run_id": {"type": "string", "description": "Audit run ID (defaults to latest run)"},
                "out": {"type": "string", "description": "Optional output directory to write threat_model_and_compliance.md"},
                "force_ai_threat_model": {"type": "boolean", "description": "Include MAESTRO/OWASP Agentic/MITRE ATLAS even if not auto-detected (default: false)"},
            },
        },
    },
    {
        "name": "sec_audit_mcp_pin",
        "description": (
            "Extract canonical SHA-256 fingerprints of static MCP tool descriptions and input schemas in a "
            "repository and detect silent rug-pull drift against a baseline lockfile or git ref."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string", "description": "Repository root directory"},
                "lockfile": {"type": "string", "description": "Optional baseline lockfile JSON path to diff against"},
                "base_ref": {"type": "string", "description": "Optional git ref (e.g. main, HEAD~1) to diff against"},
            },
            "required": ["target_dir"],
        },
    },
]


def _resolve_run_id(board: AuditBlackboard, run_id: str | None) -> str:
    if run_id:
        return run_id
    latest = board.get_latest_run()
    if not latest:
        raise ValueError("No audit run found in blackboard. Run `sec_audit_scan` first.")
    return latest.run_id


class SecAuditMcpServer:
    """Protocol handler for `sec_audit` JSON-RPC 2.0 MCP requests."""

    def __init__(self, default_db: str = DEFAULT_DB) -> None:
        self.default_db = default_db

    def _execute_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        args = arguments or {}
        if name == "sec_audit_scan":
            target_raw = args.get("target_dir")
            if not target_raw:
                raise ValueError("`target_dir` is required")
            target = Path(str(target_raw)).resolve()
            if not target.is_dir():
                raise ValueError(f"Target directory does not exist: {target}")
            board = AuditBlackboard(str(args.get("db") or self.default_db))
            run = board.create_run(target)
            preflight = run_static_preflight(
                board,
                run.run_id,
                target,
                enable_external_scanners=bool(args.get("enable_external_scanners", True)),
                enable_iac_scanners=bool(args.get("enable_iac_scanners", True)),
                enable_sca_scanners=bool(args.get("enable_sca_scanners", True)),
                sast_engine=str(args.get("sast_engine") or "auto"),
                taint_intrafile=bool(args.get("taint_intrafile", True)),
                since_ref=args.get("since"),
                resume_from=args.get("resume_from"),
            )
            return {
                "run_id": run.run_id,
                "target_dir": run.target_dir,
                "db": str(board.db_path),
                "files_indexed": preflight.files_indexed,
                "routes_found": len(preflight.routes_found),
                "coverage_units_seeded": preflight.coverage_units_seeded,
                "resume_stats": preflight.resume_stats,
                "candidate_count": len(preflight.candidate_ids),
                "preflight_candidates": preflight.candidate_ids,
                "ignored_findings_count": preflight.ignored_findings_count,
                "diff_filtered_count": preflight.diff_filtered_count,
                "external_scanners": preflight.external_scanners,
            }

        if name == "sec_audit_rules_check":
            target_raw = args.get("target_dir")
            file_raw = args.get("file_path")
            if not target_raw or not file_raw:
                raise ValueError("`target_dir` and `file_path` are required")
            return inspect_file_rules(str(target_raw), str(file_raw))

        if name == "sec_audit_group_files":
            target_raw = args.get("target_dir")
            if not target_raw:
                raise ValueError("`target_dir` is required")
            dom = args.get("domain")
            return build_semantic_file_groups(
                str(target_raw),
                max_tokens_per_group=int(args.get("max_tokens_per_group", 12000)),
                max_files_per_group=int(args.get("max_files_per_group", 12)),
                domains_filter={str(dom)} if dom else None,
            )

        if name == "sec_audit_reachability":
            target_raw = args.get("target_dir")
            packages = args.get("packages") or []
            if not target_raw or not isinstance(packages, list) or not packages:
                raise ValueError("`target_dir` and non-empty `packages` list are required")
            target = Path(str(target_raw)).resolve()
            if not target.is_dir():
                raise ValueError(f"Target directory does not exist: {target}")
            idx = RepoCallGraphIndex(target)
            return {
                "target_dir": str(target),
                "packages": [idx.check_package(str(p)).to_dict() for p in packages],
            }

        if name == "sec_audit_list_findings":
            board = AuditBlackboard(str(args.get("db") or self.default_db))
            run_id = _resolve_run_id(board, args.get("run_id"))
            findings = board.list_findings(run_id, status=args.get("status"))
            return {"run_id": run_id, "count": len(findings), "findings": findings}

        if name == "sec_audit_pr_review":
            board = AuditBlackboard(str(args.get("db") or self.default_db))
            run_id = _resolve_run_id(board, args.get("run_id"))
            return export_pr_review(
                board,
                run_id,
                str(args.get("out") or "audit_state"),
                base_ref=args.get("base_ref"),
                status=str(args.get("status") or "verified"),
            )

        if name == "sec_audit_export":
            board = AuditBlackboard(str(args.get("db") or self.default_db))
            run_id = _resolve_run_id(board, args.get("run_id"))
            exports = export_all(board, run_id, str(args.get("out") or "audit_state"))
            return {"run_id": run_id, "exports": exports}

        if name == "sec_audit_gate":
            board = AuditBlackboard(str(args.get("db") or self.default_db))
            run_id = _resolve_run_id(board, args.get("run_id"))
            verified = board.list_findings(run_id, status="verified")
            fail_on = [s.strip() for s in str(args.get("fail_on") or "critical,high").split(",") if s.strip()]
            gate = evaluate_policy_gate(
                verified,
                fail_on,
                include_hardening_notes=bool(args.get("include_hardening_notes", False)),
            )
            return {"run_id": run_id, **gate}

        if name == "sec_audit_coverage_ledger":
            board = AuditBlackboard(str(args.get("db") or self.default_db))
            run_id = _resolve_run_id(board, args.get("run_id"))
            units = board.list_coverage_units(
                run_id,
                domain=args.get("domain"),
                status=args.get("status"),
            )
            return {
                "run_id": run_id,
                "summary": board.summary(run_id)["coverage_ledger"],
                "units": units,
            }

        if name == "sec_audit_validate_run":
            board = AuditBlackboard(str(args.get("db") or self.default_db))
            run_id = _resolve_run_id(board, args.get("run_id"))
            return validate_audit_run(
                board,
                run_id,
                require_full_coverage=bool(args.get("require_full_coverage", False)),
                fail_on_unreviewed_candidates=bool(args.get("fail_on_unreviewed_candidates", False)),
            )

        if name == "sec_audit_pqc_check":
            target_raw = args.get("target_dir")
            if not target_raw:
                raise ValueError("`target_dir` is required")
            target = Path(str(target_raw)).resolve()
            if not target.is_dir():
                raise ValueError(f"Target directory does not exist: {target}")
            report = scan_pqc_readiness(
                target,
                enable_cbomkit=bool(args.get("enable_cbomkit", True)),
                include_tests=bool(args.get("include_tests", False)),
            )
            payload = {k: v for k, v in report.items() if k != "cbomkit_components"}
            if args.get("out"):
                out_dir = Path(str(args["out"])).resolve()
                out_dir.mkdir(parents=True, exist_ok=True)
                cbom_path = generate_cyclonedx_cbom(target, out_dir / "cbom.cdx.json", pqc_report=report)
                md_path = export_pqc_readiness_markdown(report, out_dir / "pqc_readiness.md")
                payload["outputs"] = {
                    "cbom_cyclonedx": str(cbom_path),
                    "pqc_readiness_markdown": str(md_path),
                }
            return payload

        if name == "sec_audit_threat_model":
            board = AuditBlackboard(str(args.get("db") or self.default_db))
            run_id = _resolve_run_id(board, args.get("run_id"))
            summary = board.summary(run_id)
            assets = board.list_assets(run_id)
            verified = board.list_findings(run_id, status="verified")
            force_ai = bool(args.get("force_ai_threat_model", False))
            report = analyze_threat_model(
                summary, assets, verified, force_ai_threat_model=force_ai
            )
            if args.get("out"):
                out_dir = Path(str(args["out"])).resolve()
                out_dir.mkdir(parents=True, exist_ok=True)
                md_path = out_dir / "threat_model_and_compliance.md"
                md_path.write_text(
                    build_threat_model_and_compliance_markdown(
                        summary, assets, verified, force_ai_threat_model=force_ai
                    ),
                    encoding="utf-8",
                )
                report["markdown_path"] = str(md_path)
            return report

        if name == "sec_audit_mcp_pin":
            target_raw = args.get("target_dir")
            if not target_raw:
                raise ValueError("`target_dir` is required")
            target = Path(str(target_raw)).resolve()
            if not target.is_dir():
                raise ValueError(f"Target directory does not exist: {target}")
            current = extract_mcp_tool_manifest(target)
            if args.get("lockfile"):
                lock_path = Path(str(args["lockfile"])).resolve()
                if not lock_path.is_file():
                    raise ValueError(f"Lockfile does not exist: {lock_path}")
                baseline = json.loads(lock_path.read_text(encoding="utf-8"))
                return {"mode": "lockfile", **diff_mcp_tool_manifests(baseline, current)}
            if args.get("base_ref"):
                baseline = extract_mcp_tool_manifest_at_git_ref(target, str(args["base_ref"]))
                return {"mode": "git_ref", "base_ref": str(args["base_ref"]), **diff_mcp_tool_manifests(baseline, current)}
            return current

        raise KeyError(f"Unknown tool: {name}")

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request/notification dict."""
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        # Notifications have no `id` and expect no response
        if req_id is None and isinstance(method, str) and method.startswith("notifications/"):
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "sec-audit-defensive-mcp",
                        "version": __version__,
                    },
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": MCP_TOOLS},
            }

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments") or {}
            if not isinstance(tool_name, str):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: `name` must be a string"},
                }
            try:
                payload = self._execute_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, indent=2),
                            }
                        ],
                        "isError": False,
                    },
                }
            except KeyError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": str(exc)},
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> int:
        """Serve newline-delimited JSON-RPC 2.0 MCP traffic over stdio."""
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for raw_line in inp:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out.write(json.dumps(err_resp) + "\n")
                out.flush()
                continue
            if not isinstance(msg, dict):
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                out.write(json.dumps(resp) + "\n")
                out.flush()
        return 0


def run_mcp_server(default_db: str = DEFAULT_DB) -> int:
    server = SecAuditMcpServer(default_db=default_db)
    return server.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(run_mcp_server())
