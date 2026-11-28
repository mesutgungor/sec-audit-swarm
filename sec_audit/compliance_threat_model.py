"""Automated Mermaid threat-model diagram & multi-framework compliance matrix exporter.

Maps indexed repository assets (routes, database/cache/external sinks, container/IaC,
MCP/AI tools) and verified findings to:
  - OWASP ASVS v5.0
  - OWASP Top 10 (2021) & OWASP API Security Top 10 (2023)
  - OWASP LLM & Agentic Top 10 (2025/2026)
  - CIS Docker / Kubernetes / Cloud Benchmarks
  - PCI-DSS v4.0 & SOC 2 Trust Services Criteria
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

# Crosswalk from CWE / Category to major security & compliance standards
COMPLIANCE_CONTROLS: list[dict[str, Any]] = [
    {
        "control_id": "CTRL-AUTH-01",
        "domain": "Authentication, Session & CSRF Management",
        "cwes": {"CWE-287", "CWE-306", "CWE-352", "CWE-384", "CWE-613", "CWE-614", "CWE-1004"},
        "owasp_asvs": "ASVS V2 / V3",
        "owasp_top10": "A07:2021 / API2:2023",
        "owasp_llm": "—",
        "cis": "CIS AppSec 2.1",
        "pci_soc2": "PCI-DSS 8.3 / SOC2 CC6.1",
    },
    {
        "control_id": "CTRL-AUTHZ-02",
        "domain": "Object & Function Authorization (BOLA/RBAC)",
        "cwes": {"CWE-284", "CWE-639", "CWE-732", "CWE-862", "CWE-915"},
        "owasp_asvs": "ASVS V4",
        "owasp_top10": "A01:2021 / API1:2023 / API3:2023",
        "owasp_llm": "LLM06 (Excessive Agency)",
        "cis": "CIS IAM 1.16",
        "pci_soc2": "PCI-DSS 7.2 / SOC2 CC6.3",
    },
    {
        "control_id": "CTRL-INJ-03",
        "domain": "Input Validation, Parameterization & Output Encoding",
        "cwes": {"CWE-22", "CWE-74", "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-95", "CWE-116", "CWE-502"},
        "owasp_asvs": "ASVS V5",
        "owasp_top10": "A03:2021 / A08:2021",
        "owasp_llm": "LLM01 (Prompt Injection) / LLM02",
        "cis": "CIS AppSec 5.1",
        "pci_soc2": "PCI-DSS 6.2.4 / SOC2 CC6.6",
    },
    {
        "control_id": "CTRL-CRYPTO-04",
        "domain": "Cryptography, Secret Hygiene & Transport TLS",
        "cwes": {"CWE-259", "CWE-295", "CWE-319", "CWE-321", "CWE-327", "CWE-328", "CWE-338", "CWE-798"},
        "owasp_asvs": "ASVS V6 / V9",
        "owasp_top10": "A02:2021",
        "owasp_llm": "LLM02 (Sensitive Info Disclosure)",
        "cis": "CIS Crypto 3.1",
        "pci_soc2": "PCI-DSS 3.5 / 4.2 / SOC2 CC6.7",
    },
    {
        "control_id": "CTRL-INFRA-05",
        "domain": "Container, Cloud IaC & Runtime Hardening",
        "cwes": {"CWE-16", "CWE-209", "CWE-250", "CWE-489", "CWE-532", "CWE-668", "CWE-693"},
        "owasp_asvs": "ASVS V14",
        "owasp_top10": "A05:2021 / API8:2023",
        "owasp_llm": "LLM06 (Sandbox Isolation)",
        "cis": "CIS Docker 4.1 / CIS K8s 5.2",
        "pci_soc2": "PCI-DSS 2.2 / SOC2 CC7.1",
    },
    {
        "control_id": "CTRL-SUPPLY-06",
        "domain": "Supply Chain, Dependencies, CI/CD & AI/MCP Tool Integrity",
        "cwes": {"CWE-494", "CWE-506", "CWE-829", "CWE-918", "CWE-1059", "CWE-1104", "CWE-1395"},
        "owasp_asvs": "ASVS V10 / V14.2",
        "owasp_top10": "A06:2021 / A10:2021 / API9:2023",
        "owasp_llm": "LLM03 (Supply Chain) / MCP Security",
        "cis": "CIS Supply Chain 1.1",
        "pci_soc2": "PCI-DSS 6.3.2 / SOC2 CC8.1",
    },
]

SEVERITY_PENALTY = {
    "critical": 22,
    "high": 10,
    "medium": 4,
    "low": 1,
    "info": 0,
}


def compute_posture_score(verified_findings: list[dict[str, Any]]) -> tuple[int, str]:
    penalty = sum(SEVERITY_PENALTY.get(f["severity"].lower(), 2) for f in verified_findings)
    score = max(0, 100 - min(100, penalty))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _sanitize_mermaid_label(text: str) -> str:
    cleaned = re.sub(r'["\[\]<>`]', "'", text)
    return cleaned[:65]


def build_threat_model_and_compliance_markdown(
    summary: dict[str, Any],
    assets: list[dict[str, Any]],
    verified_findings: list[dict[str, Any]],
) -> str:
    run = summary["run"]
    score, grade = compute_posture_score(verified_findings)
    routes = [a for a in assets if a["asset_type"] == "route"]
    iac_files = [a for a in assets if a["asset_type"] == "iac_file"]
    dep_files = [a for a in assets if a["asset_type"] == "dependency_file"]

    # Group findings by control domain
    findings_by_ctrl: dict[str, list[dict[str, Any]]] = {c["control_id"]: [] for c in COMPLIANCE_CONTROLS}
    unmapped: list[dict[str, Any]] = []
    for f in verified_findings:
        cwe = f["cwe_id"].upper().strip()
        matched = False
        for ctrl in COMPLIANCE_CONTROLS:
            if cwe in ctrl["cwes"]:
                findings_by_ctrl[ctrl["control_id"]].append(f)
                matched = True
                break
        if not matched:
            unmapped.append(f)

    # Build Mermaid Threat-Model Architecture & Trust-Boundary Diagram
    mermaid_lines = [
        "```mermaid",
        "flowchart LR",
        '    CLIENT["External Client / Untrusted Caller"] -->|"HTTP / API / MCP Input"| EDGE["Application Entry & Auth Boundary"]',
    ]

    if routes:
        for idx, rt in enumerate(routes[:8], start=1):
            meta = rt.get("metadata") or {}
            r_label = _sanitize_mermaid_label(f"{meta.get('route', rt['path'])}")
            mermaid_lines.append(f'    EDGE --> R{idx}["Route: {r_label}"]')
    else:
        mermaid_lines.append('    EDGE --> APP["Application Core & Handlers"]')

    mermaid_lines.extend(
        [
            '    subgraph TRUST["Internal Application & Data Trust Boundary"]',
            '        DATA["Database / SQL / Cache Layer"]',
            '        FS["Filesystem & Subprocess Boundary"]',
            '        AIMCP["AI / LLM / MCP Tool Boundary"]',
            "    end",
        ]
    )

    if routes:
        mermaid_lines.append("    R1 --> DATA")
        mermaid_lines.append("    R1 --> FS")
    else:
        mermaid_lines.append("    APP --> DATA")
        mermaid_lines.append("    APP --> FS")
        mermaid_lines.append("    APP --> AIMCP")

    # Attach top verified critical/high threat annotations to diagram nodes
    for idx, f in enumerate(verified_findings[:6], start=1):
        t_label = _sanitize_mermaid_label(f"{f['finding_id']} ({f['severity'].upper()} {f['cwe_id']}): {f['title'][:38]}")
        cwe = f["cwe_id"]
        target_node = "EDGE"
        if cwe in {"CWE-89", "CWE-319"}:
            target_node = "DATA"
        elif cwe in {"CWE-22", "CWE-78", "CWE-250"}:
            target_node = "FS"
        elif "mcp" in f["category"].lower() or "ai" in f["category"].lower():
            target_node = "AIMCP"
        mermaid_lines.append(f'    THREAT{idx}["Threat {t_label}"] -.-> {target_node}')

    mermaid_lines.append("```")

    lines: list[str] = [
        f"# Threat Model & Multi-Framework Compliance Report ({run['run_id']})",
        "",
        f"- **Target Repository:** `{run['target_dir']}`",
        f"- **Security Posture Score:** **`{score}/100` (Grade `{grade}`)**",
        f"- **Indexed Surface:** `{len(routes)}` routes, `{len(iac_files)}` IaC manifests, `{len(dep_files)}` dependency manifests",
        f"- **Verified Findings:** `{len(verified_findings)}`",
        "",
        "## 1. Automated Data-Flow & Trust-Boundary Threat Model",
        "",
        *mermaid_lines,
        "",
        "## 2. Multi-Framework Compliance Crosswalk Matrix",
        "",
        "| Control ID | Security Domain | Status | Open Findings | OWASP ASVS v5 | OWASP Top 10 / API | OWASP LLM / Agentic | CIS Benchmark | PCI-DSS v4.0 / SOC 2 |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for ctrl in COMPLIANCE_CONTROLS:
        cid = ctrl["control_id"]
        matched_f = findings_by_ctrl[cid]
        if not matched_f:
            status_badge = "PASS"
            f_ids = "0 (Clean)"
        else:
            max_sev = matched_f[0]["severity"].upper()
            status_badge = f"FAIL ({max_sev})"
            f_ids = ", ".join(x["finding_id"] for x in matched_f[:6])
            if len(matched_f) > 6:
                f_ids += f" (+{len(matched_f) - 6} more)"

        lines.append(
            f"| `{cid}` | {ctrl['domain']} | **{status_badge}** | {f_ids} | {ctrl['owasp_asvs']} | "
            f"{ctrl['owasp_top10']} | {ctrl['owasp_llm']} | {ctrl['cis']} | {ctrl['pci_soc2']} |"
        )

    lines.append("")
    if unmapped:
        lines.append(
            f"_Additional verified findings outside standard buckets: {', '.join(f['finding_id'] for f in unmapped)}_"
        )
        lines.append("")

    return "\n".join(lines)
