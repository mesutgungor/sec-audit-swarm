"""Export verified static audit findings to SARIF 2.1.0, Markdown, NEEDS-VALIDATION,
Semgrep rules, Threat Model/Compliance Matrix, CycloneDX SBOM, Coverage Ledger, and JSON."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sec_audit import __version__
from sec_audit.blackboard import AuditBlackboard
from sec_audit.compliance_threat_model import build_threat_model_and_compliance_markdown
from sec_audit.pqc_cbom import (
    export_pqc_readiness_markdown,
    generate_cyclonedx_cbom,
    scan_pqc_readiness,
)
from sec_audit.run_validator import validate_audit_run
from sec_audit.sbom_supply_chain import generate_cyclonedx_sbom

SARIF_LEVEL_BY_SEVERITY = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

SEMGREP_SEVERITY_BY_SEVERITY = {
    "critical": "ERROR",
    "high": "ERROR",
    "medium": "WARNING",
    "low": "INFO",
    "info": "INFO",
}


def build_sarif(run_info: dict[str, Any], verified_findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate a SARIF 2.1.0 document containing strictly verified findings."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in verified_findings:
        rule_id = f"SEC-SWARM-{f['cwe_id']}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f["category"].replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": f["title"]},
                "help": {"text": f["remediation"]},
                "properties": {
                    "tags": [tag for tag in ["security", f["cwe_id"], f["owasp_ref"]] if tag],
                },
            }

        reach_data: dict[str, Any] = {}
        raw_reach = f.get("reachability_json")
        if raw_reach:
            try:
                reach_data = json.loads(raw_reach)
            except (TypeError, json.JSONDecodeError):
                reach_data = {}

        finding_kind = f.get("finding_kind") or "vulnerability"
        level = SARIF_LEVEL_BY_SEVERITY.get(f["severity"], "warning")
        # Defense-in-depth hardening notes should never surface as blocking SARIF errors
        if finding_kind == "hardening_note" and level == "error":
            level = "warning"

        props: dict[str, Any] = {
            "findingId": f["finding_id"],
            "severity": f["severity"],
            "findingKind": finding_kind,
            "verificationTier": f.get("verification_tier") or "static_verified",
            "authorWorker": f["author_worker"],
            "verifierWorker": f["verifier_worker"],
        }
        if f.get("preconditions"):
            props["preconditions"] = f["preconditions"]
        if f.get("mitigated_paths"):
            props["mitigatedPaths"] = f["mitigated_paths"]
        if f.get("existing_test_refs"):
            props["existingTestRefs"] = f["existing_test_refs"]
        if reach_data:
            props["reachability"] = reach_data

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": (
                        f"[{finding_kind}] {f['title']} ({f['cwe_id']}). "
                        f"Analysis: {f['analysis']} "
                        f"Verification: {f['verification_rationale']} "
                        f"Remediation: {f['remediation']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file_path"]},
                            "region": {
                                "startLine": int(f["start_line"]),
                                "endLine": int(f["end_line"]),
                            },
                        }
                    }
                ],
                "properties": props,
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Antigravity Defensive Audit Swarm",
                        "version": __version__,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "automationDetails": {"id": run_info["run_id"]},
                "results": results,
            }
        ],
    }


def _render_finding_details(lines: list[str], findings: list[dict[str, Any]]) -> None:
    lines.extend(
        [
            "| ID | Kind | Severity | CWE | Location | Title | Verifier |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for f in findings:
        loc = f"`{f['file_path']}:{f['start_line']}`"
        kind = f.get("finding_kind") or "vulnerability"
        lines.append(
            f"| {f['finding_id']} | `{kind}` | **{f['severity'].upper()}** | {f['cwe_id']} | {loc} | {f['title']} | `{f['verifier_worker']}` |"
        )
    lines.append("")

    for f in findings:
        reach_line = ""
        raw_reach = f.get("reachability_json")
        if raw_reach:
            try:
                rd = json.loads(raw_reach)
                if rd.get("status"):
                    reach_line = (
                        f"- **SCA Call-Graph Reachability:** `{rd['status']}` "
                        f"(imports: `{rd.get('import_count', 0)}`, call sites: `{rd.get('call_count', 0)}`)"
                    )
            except (TypeError, json.JSONDecodeError):
                pass
        kind = f.get("finding_kind") or "vulnerability"
        tier = f.get("verification_tier") or "static_verified"
        extra_meta: list[str] = []
        if reach_line:
            extra_meta.append(reach_line)
        if f.get("preconditions"):
            extra_meta.append(f"- **Preconditions:** {f['preconditions']}")
        if f.get("mitigated_paths"):
            extra_meta.append(f"- **Mitigated Sibling Paths:** {f['mitigated_paths']}")
        if f.get("existing_test_refs"):
            extra_meta.append(f"- **Existing Test References:** {f['existing_test_refs']}")
        lines.extend(
            [
                f"### {f['finding_id']} — {f['title']} (`{kind}`, `{f['severity'].upper()}`, `{f['cwe_id']}`, `{tier}`)",
                "",
                f"- **Location:** `{f['file_path']}:{f['start_line']}-{f['end_line']}`",
                f"- **Category / OWASP:** `{f['category']}` / `{f['owasp_ref'] or 'N/A'}`",
                f"- **Authored By:** `{f['author_worker']}` | **Verified By:** `{f['verifier_worker']}` (`{tier}`)",
                *extra_meta,
                "",
                "**Evidence Snippet:**",
                "```",
                f["evidence_snippet"],
                "```",
                "",
                f"**Static Analysis:** {f['analysis']}",
                "",
                f"**Independent Verification:** {f['verification_rationale']}",
                "",
                f"**Recommended Remediation:** {f['remediation']}",
                "",
            ]
        )


def build_markdown_report(
    summary: dict[str, Any],
    verified_findings: list[dict[str, Any]],
    rejected_findings: list[dict[str, Any]],
    candidates: list[dict[str, Any]],
    needs_validation_findings: list[dict[str, Any]] | None = None,
) -> str:
    """Render a concise engineering audit report separating vulnerabilities from hardening notes."""
    run = summary["run"]
    sev = summary["verified_by_severity"]
    cov = summary.get("coverage_ledger", {})
    nv_list = needs_validation_findings or []

    vulns = [f for f in verified_findings if (f.get("finding_kind") or "vulnerability") == "vulnerability"]
    hardening = [f for f in verified_findings if (f.get("finding_kind") or "vulnerability") == "hardening_note"]

    lines: list[str] = [
        f"# Defensive Source-Code Security Audit Report ({run['run_id']})",
        "",
        f"- **Target Repository:** `{run['target_dir']}`",
        f"- **Created (UTC):** `{run['created_at']}`",
        f"- **Verified Findings:** `{len(verified_findings)}` "
        f"(Vulnerabilities: `{len(vulns)}`, Defense-in-Depth Hardening Notes: `{len(hardening)}`)",
        f"- **Verified by Severity:** Critical: {sev['critical']}, High: {sev['high']}, Medium: {sev['medium']}, Low: {sev['low']}, Info: {sev['info']}",
        f"- **Needs Validation (Unresolved / Unassigned Severity):** `{len(nv_list)}` (see `NEEDS-VALIDATION.md`)",
        f"- **Rejected Candidates (Filtered FPs):** `{len(rejected_findings)}`",
        f"- **Unreviewed Candidates Remaining:** `{len(candidates)}`",
        f"- **Coverage Ledger Completion:** `{cov.get('completion_pct', 100.0)}%` (`{cov.get('total_units', 0)}` tracked units)",
        "",
        "## Verified Vulnerabilities",
        "",
    ]

    if not vulns:
        lines.append("_No verified vulnerabilities recorded for this run._")
        lines.append("")
    else:
        _render_finding_details(lines, vulns)

    if hardening:
        lines.extend(["## Defense-in-Depth Hardening Notes", ""])
        _render_finding_details(lines, hardening)

    if rejected_findings:
        lines.extend(["## Rejected Candidates (False-Positive Log)", ""])
        for f in rejected_findings:
            lines.append(
                f"- **{f['finding_id']}** (`{f['file_path']}:{f['start_line']}`, `{f['cwe_id']}`): "
                f"Rejected by `{f['verifier_worker']}` — {f['verification_rationale']}"
            )
        lines.append("")

    return "\n".join(lines)


def build_needs_validation_markdown(
    summary: dict[str, Any],
    needs_validation_findings: list[dict[str, Any]],
) -> str:
    """Render `NEEDS-VALIDATION.md` listing findings with explicit unresolved questions and no severity."""
    run = summary["run"]
    lines: list[str] = [
        f"# Findings Requiring Human / Environment Validation ({run['run_id']})",
        "",
        f"- **Target Repository:** `{run['target_dir']}`",
        f"- **Total Unresolved Items:** `{len(needs_validation_findings)}`",
        "- **Severity Policy:** Items below intentionally carry **no assigned severity** (`unassigned`) "
        "and do not block CI gates until the exact unresolved fact is answered.",
        "",
    ]
    if not needs_validation_findings:
        lines.append("_No unresolved `needs_validation` items for this run._\n")
        return "\n".join(lines)

    lines.extend(
        [
            "| ID | CWE | Location | Title | Unresolved Question |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for f in needs_validation_findings:
        q = (f.get("unresolved_question") or f.get("verification_rationale") or "").replace("\n", " ")
        lines.append(
            f"| `{f['finding_id']}` | `{f['cwe_id']}` | `{f['file_path']}:{f['start_line']}` | {f['title']} | {q} |"
        )
    lines.append("")

    for f in needs_validation_findings:
        lines.extend(
            [
                f"## {f['finding_id']} — {f['title']} (`{f['cwe_id']}`, `unassigned`)",
                "",
                f"- **Location:** `{f['file_path']}:{f['start_line']}-{f['end_line']}`",
                f"- **Authored By:** `{f['author_worker']}` | **Deferred By:** `{f['verifier_worker']}`",
                f"- **Unresolved Question:** {f.get('unresolved_question') or f['verification_rationale']}",
                "",
                "**Evidence Snippet:**",
                "```",
                f["evidence_snippet"],
                "```",
                "",
                f"**Verifier Notes:** {f['verification_rationale']}",
                "",
                f"**Suggested Remediation (if confirmed):** {f['remediation']}",
                "",
            ]
        )

    return "\n".join(lines)


def build_semgrep_rules(verified_findings: list[dict[str, Any]]) -> str:
    """Emit defensive Semgrep YAML rules for verified findings with patterns."""
    pattern_findings = [f for f in verified_findings if f.get("semgrep_pattern")]
    if not pattern_findings:
        return "rules: []\n"

    lines = ["rules:"]
    seen_patterns: set[str] = set()
    for f in pattern_findings:
        pat = f["semgrep_pattern"].strip()
        if pat in seen_patterns:
            continue
        seen_patterns.add(pat)
        rule_id = f"defensive-swarm-{f['finding_id'].lower()}-{f['cwe_id'].lower()}"
        msg_raw = f"{f['title']} ({f['cwe_id']}). {f['remediation']}".strip()
        sev = SEMGREP_SEVERITY_BY_SEVERITY.get(f["severity"], "WARNING")
        lang = "python" if f["file_path"].endswith(".py") else "generic"
        lines.extend(
            [
                f"  - id: {rule_id}",
                f"    pattern: {json.dumps(pat)}",
                f"    message: {json.dumps(msg_raw)}",
                f"    severity: {sev}",
                f"    languages: [{lang}]",
                "    metadata:",
                f"      cwe: {json.dumps(f['cwe_id'])}",
                f"      owasp: {json.dumps(f['owasp_ref'])}",
            ]
        )
    return "\n".join(lines) + "\n"


def export_all(board: AuditBlackboard, run_id: str, output_dir: str | Path) -> dict[str, str]:
    """Write SARIF 2.1.0, Markdown, NEEDS-VALIDATION, Semgrep rules, Threat Model, SBOM,
    Coverage Ledger JSON, structured `findings.json`, and deterministic validation report."""
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    summary = board.summary(run_id)
    assets = board.list_assets(run_id)
    coverage = board.list_coverage_units(run_id)
    verified = board.list_findings(run_id, status="verified")
    needs_val = board.list_findings(run_id, status="needs_validation")
    rejected = board.list_findings(run_id, status="rejected")
    candidates = board.list_findings(run_id, status="candidate")
    validation = validate_audit_run(board, run_id)

    sarif_path = out / "report.sarif"
    md_path = out / "report.md"
    nv_path = out / "NEEDS-VALIDATION.md"
    semgrep_path = out / "custom_semgrep_rules.yml"
    tm_path = out / "threat_model_and_compliance.md"
    sbom_path = out / "sbom.cdx.json"
    findings_json_path = out / "findings.json"
    coverage_json_path = out / "coverage-ledger.json"
    validation_path = out / "validation_report.json"

    sarif_path.write_text(
        json.dumps(build_sarif(summary["run"], verified), indent=2) + "\n",
        encoding="utf-8",
    )
    md_path.write_text(
        build_markdown_report(summary, verified, rejected, candidates, needs_val),
        encoding="utf-8",
    )
    nv_path.write_text(
        build_needs_validation_markdown(summary, needs_val),
        encoding="utf-8",
    )
    semgrep_path.write_text(
        build_semgrep_rules(verified),
        encoding="utf-8",
    )
    tm_path.write_text(
        build_threat_model_and_compliance_markdown(summary, assets, verified),
        encoding="utf-8",
    )
    findings_json_path.write_text(
        json.dumps(
            {
                "run": summary["run"],
                "summary": summary["findings_by_status"],
                "verified_by_kind": summary["verified_by_kind"],
                "verified": verified,
                "needs_validation": needs_val,
                "rejected": rejected,
                "candidate": candidates,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    coverage_json_path.write_text(
        json.dumps(
            {
                "run_id": run_id,
                "summary": summary["coverage_ledger"],
                "units": coverage,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    validation_path.write_text(
        json.dumps(validation, indent=2) + "\n",
        encoding="utf-8",
    )
    generate_cyclonedx_sbom(summary["run"]["target_dir"], sbom_path)

    cbom_path = out / "cbom.cdx.json"
    pqc_md_path = out / "pqc_readiness.md"
    pqc_report = scan_pqc_readiness(summary["run"]["target_dir"], enable_cbomkit=True)
    generate_cyclonedx_cbom(summary["run"]["target_dir"], cbom_path, pqc_report=pqc_report)
    export_pqc_readiness_markdown(pqc_report, pqc_md_path)

    return {
        "sarif": str(sarif_path),
        "markdown": str(md_path),
        "needs_validation": str(nv_path),
        "findings_json": str(findings_json_path),
        "coverage_ledger": str(coverage_json_path),
        "validation_report": str(validation_path),
        "semgrep_rules": str(semgrep_path),
        "threat_model_compliance": str(tm_path),
        "sbom_cyclonedx": str(sbom_path),
        "cbom_cyclonedx": str(cbom_path),
        "pqc_readiness_markdown": str(pqc_md_path),
    }
