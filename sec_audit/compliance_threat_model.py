"""Automated STRIDE + Agentic AI (CSA MAESTRO, OWASP Agentic, MITRE ATLAS, NIST AI RMF)
Threat Modeling & Multi-Framework Compliance Matrix Engine.

Features:
  1. Automatic Repository Architecture & AI/Agentic/MCP Fingerprinting:
     - Detects actual architectural layers (Web/API, Auth, Database/Cache, Filesystem/Exec,
       IaC/CI-CD, Agentic AI frameworks, RAG vector stores, MCP servers/clients).
  2. Full STRIDE Threat Analysis (for every repository):
     - Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service,
       Elevation of Privilege — mapped directly to verified findings + trust boundaries.
     - Dynamic Mermaid Data-Flow & Trust-Boundary Diagram reflecting detected surfaces.
  3. Conditional Agentic AI & MCP Threat Modeling (auto-activated when an Agentic AI app
     or MCP server/client is detected, or when `force_ai_threat_model=True`):
     - CSA MAESTRO 7-Layer Agentic AI Threat Model (with 7-layer Mermaid diagram)
     - OWASP Agentic AI Security Threats (ASI01–ASI10) & OWASP LLM Top 10 (2025)
     - MITRE ATLAS Adversarial Technique Mapping (AML.T00xx)
     - NIST AI RMF 1.0 (GOVERN / MAP / MEASURE / MANAGE) Readiness Checklist
  4. Multi-Framework Compliance Crosswalk Matrix:
     - OWASP ASVS v5.0, OWASP Top 10 / API Top 10, OWASP LLM/Agentic, CIS Benchmarks,
       PCI-DSS v4.0, and SOC 2 Trust Services Criteria.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# 1. Multi-Framework Compliance Controls (Expanded CWE Crosswalk)
# ---------------------------------------------------------------------------
COMPLIANCE_CONTROLS: list[dict[str, Any]] = [
    {
        "control_id": "CTRL-AUTH-01",
        "domain": "Authentication, Session & CSRF Management",
        "cwes": {
            "CWE-287", "CWE-290", "CWE-306", "CWE-345", "CWE-346", "CWE-347",
            "CWE-352", "CWE-384", "CWE-613", "CWE-614", "CWE-640", "CWE-1004",
        },
        "owasp_asvs": "ASVS V2 / V3",
        "owasp_top10": "A07:2021 / API2:2023",
        "owasp_llm": "ASI03 (Identity Abuse)",
        "cis": "CIS AppSec 2.1",
        "pci_soc2": "PCI-DSS 8.3 / SOC2 CC6.1",
    },
    {
        "control_id": "CTRL-AUTHZ-02",
        "domain": "Object & Function Authorization (BOLA/RBAC/Privilege Boundaries)",
        "cwes": {
            "CWE-269", "CWE-284", "CWE-362", "CWE-441", "CWE-639",
            "CWE-732", "CWE-862", "CWE-863", "CWE-915",
        },
        "owasp_asvs": "ASVS V4",
        "owasp_top10": "A01:2021 / API1:2023 / API3:2023",
        "owasp_llm": "LLM06 / ASI02 / ASI03",
        "cis": "CIS IAM 1.16",
        "pci_soc2": "PCI-DSS 7.2 / SOC2 CC6.3",
    },
    {
        "control_id": "CTRL-INJ-03",
        "domain": "Input Validation, Parameterization, Injection & Output Encoding",
        "cwes": {
            "CWE-22", "CWE-59", "CWE-74", "CWE-78", "CWE-79", "CWE-88",
            "CWE-89", "CWE-90", "CWE-94", "CWE-95", "CWE-113", "CWE-116",
            "CWE-434", "CWE-502", "CWE-601", "CWE-611", "CWE-943",
            "CWE-1321", "CWE-1333", "CWE-1336",
        },
        "owasp_asvs": "ASVS V5",
        "owasp_top10": "A03:2021 / A08:2021",
        "owasp_llm": "LLM01 / LLM05 / ASI01 / ASI05",
        "cis": "CIS AppSec 5.1",
        "pci_soc2": "PCI-DSS 6.2.4 / SOC2 CC6.6",
    },
    {
        "control_id": "CTRL-CRYPTO-04",
        "domain": "Cryptography, PQC Readiness, Secret Hygiene & Transport TLS",
        "cwes": {
            "CWE-200", "CWE-208", "CWE-256", "CWE-259", "CWE-294", "CWE-295",
            "CWE-311", "CWE-312", "CWE-319", "CWE-321", "CWE-326", "CWE-327",
            "CWE-328", "CWE-329", "CWE-330", "CWE-338", "CWE-522", "CWE-524",
            "CWE-598", "CWE-798",
        },
        "owasp_asvs": "ASVS V6 / V9",
        "owasp_top10": "A02:2021",
        "owasp_llm": "LLM02 (Sensitive Info Disclosure)",
        "cis": "CIS Crypto 3.1",
        "pci_soc2": "PCI-DSS 3.5 / 4.2 / SOC2 CC6.7",
    },
    {
        "control_id": "CTRL-INFRA-05",
        "domain": "Container, Cloud IaC, Network & Runtime Hardening",
        "cwes": {
            "CWE-16", "CWE-209", "CWE-250", "CWE-377", "CWE-400", "CWE-489",
            "CWE-532", "CWE-668", "CWE-693", "CWE-770", "CWE-942", "CWE-1021",
        },
        "owasp_asvs": "ASVS V14",
        "owasp_top10": "A05:2021 / API8:2023",
        "owasp_llm": "LLM06 / LLM10 / ASI08",
        "cis": "CIS Docker 4.1 / CIS K8s 5.2",
        "pci_soc2": "PCI-DSS 2.2 / SOC2 CC7.1",
    },
    {
        "control_id": "CTRL-SUPPLY-06",
        "domain": "Supply Chain, Dependencies, CI/CD & AI/MCP Tool Integrity",
        "cwes": {
            "CWE-426", "CWE-427", "CWE-494", "CWE-506", "CWE-829",
            "CWE-918", "CWE-1059", "CWE-1104", "CWE-1395",
        },
        "owasp_asvs": "ASVS V10 / V14.2",
        "owasp_top10": "A06:2021 / A10:2021 / API9:2023",
        "owasp_llm": "LLM03 / ASI04 / ASI09 (MCP Security)",
        "cis": "CIS Supply Chain 1.1",
        "pci_soc2": "PCI-DSS 6.3.2 / SOC2 CC8.1",
    },
]

# ---------------------------------------------------------------------------
# 2. STRIDE Threat Model Mapping
# ---------------------------------------------------------------------------
STRIDE_CATEGORIES: list[dict[str, Any]] = [
    {
        "code": "S",
        "name": "Spoofing",
        "question": "Can an attacker impersonate a user, service, proxy, webhook sender, or peer agent?",
        "cwes": {
            "CWE-287", "CWE-290", "CWE-294", "CWE-295", "CWE-306", "CWE-321",
            "CWE-345", "CWE-346", "CWE-347", "CWE-384", "CWE-640", "CWE-798",
        },
        "categories": {"auth", "auth-access", "jwt", "oauth", "secrets", "ip-spoofing"},
        "mitigation": "Enforce strong authentication, verified JWT/HMAC signatures, trusted-proxy CIDR boundaries, and secret rotation.",
    },
    {
        "code": "T",
        "name": "Tampering",
        "question": "Can an attacker modify code, queries, files, prompts, tool definitions, CI pipelines, or state?",
        "cwes": {
            "CWE-22", "CWE-59", "CWE-74", "CWE-78", "CWE-79", "CWE-88", "CWE-89",
            "CWE-90", "CWE-94", "CWE-95", "CWE-113", "CWE-116", "CWE-352", "CWE-426",
            "CWE-427", "CWE-434", "CWE-494", "CWE-502", "CWE-506", "CWE-611",
            "CWE-829", "CWE-915", "CWE-943", "CWE-1321", "CWE-1336",
        },
        "categories": {"injection", "xss", "sqli", "ssti", "deserialization", "cicd", "supply-chain", "ai-mcp", "mcp"},
        "mitigation": "Parameterize all queries/commands, canonicalize paths, pin CI/MCP dependencies by SHA, and validate/sanitize untrusted inputs.",
    },
    {
        "code": "R",
        "name": "Repudiation",
        "question": "Can actions, privilege revocations, or agent tool invocations happen without intact auditability or invalidation?",
        "cwes": {"CWE-223", "CWE-294", "CWE-362", "CWE-613", "CWE-778"},
        "categories": {"cache-invalidation", "session", "logging", "audit"},
        "mitigation": "Maintain tamper-evident append-only audit logs, atomic state transitions, and synchronous session/permission cache invalidation.",
    },
    {
        "code": "I",
        "name": "Information Disclosure",
        "question": "Can sensitive data, credentials, private records, RAG chunks, or internal network responses leak?",
        "cwes": {
            "CWE-200", "CWE-208", "CWE-209", "CWE-256", "CWE-311", "CWE-312",
            "CWE-319", "CWE-326", "CWE-327", "CWE-328", "CWE-330", "CWE-338",
            "CWE-522", "CWE-524", "CWE-532", "CWE-598", "CWE-639", "CWE-918",
        },
        "categories": {"crypto", "crypto-secrets", "pqc-readiness", "ssrf", "idor", "info-leak"},
        "mitigation": "Enforce object/tenant scoping (including RAG ACL filters), TLS 1.2+/PQC-agile crypto, secret scrubbing, and outbound SSRF allowlists.",
    },
    {
        "code": "D",
        "name": "Denial of Service",
        "question": "Can untrusted input exhaust CPU, regex engines, memory, LLM token budgets, or crash routing?",
        "cwes": {"CWE-400", "CWE-674", "CWE-770", "CWE-835", "CWE-1333"},
        "categories": {"dos", "redos", "rate-limit", "resource-exhaustion"},
        "mitigation": "Escape regex inputs, bound loop/step/token budgets, enforce timeouts, and rate-limit expensive endpoints.",
    },
    {
        "code": "E",
        "name": "Elevation of Privilege",
        "question": "Can a low-privilege user, container, workflow, or AI agent gain unauthorized roles or host/admin access?",
        "cwes": {
            "CWE-250", "CWE-269", "CWE-284", "CWE-441", "CWE-601", "CWE-732",
            "CWE-862", "CWE-863", "CWE-942", "CWE-1021",
        },
        "categories": {"rbac", "privesc", "container", "iac", "cors", "access-control"},
        "mitigation": "Enforce least-privilege RBAC/IAM, rootless/sandboxed execution, human-in-the-loop gates for destructive agent tools, and strict CORS.",
    },
]

# ---------------------------------------------------------------------------
# 3. CSA MAESTRO 7-Layer Agentic AI Threat Model
# ---------------------------------------------------------------------------
MAESTRO_LAYERS: list[dict[str, Any]] = [
    {
        "layer": "L7",
        "name": "Agent Ecosystem",
        "scope": "MCP servers/clients, A2A protocols, external plugins/tools, skill/instruction files (`SKILL.md`/`AGENTS.md`), third-party registries (`npx`/`uvx`)",
        "threats": "MCP tool poisoning & hidden Unicode directives, rug pulls, cross-server tool shadowing, unpinned `npx -y`/`uvx` execution, untrusted A2A delegation",
        "cwes": {"CWE-74", "CWE-116", "CWE-494", "CWE-506", "CWE-829", "CWE-1104"},
        "keywords": ("mcp", "tool poisoning", "npx", "uvx", "skill.md", "agents.md", "hooks.json", "unicode", "plugin"),
        "owasp_agentic": "ASI04 · ASI07 · ASI09",
        "mitre_atlas": "AML.T0010 · AML.T0051",
    },
    {
        "layer": "L6",
        "name": "Security & Compliance (Cross-Cutting)",
        "scope": "Identity, RBAC, approval gates, secret management (`mcp.json` env), separation of duties, policy enforcement",
        "threats": "Wildcard `autoApprove`/`bypassPermissions`, hardcoded API tokens, confused-deputy over-scoped agent OAuth/DB credentials, missing SoD",
        "cwes": {"CWE-250", "CWE-269", "CWE-284", "CWE-287", "CWE-306", "CWE-798", "CWE-862", "CWE-863"},
        "keywords": ("autoapprove", "bypasspermissions", "secret", "token", "auth", "permission", "rbac", "credential"),
        "owasp_agentic": "ASI03 · ASI10",
        "mitre_atlas": "AML.T0048 · AML.T0057",
    },
    {
        "layer": "L5",
        "name": "Evaluation & Observability",
        "scope": "Safety guardrails, output validation, telemetry/traces, token/step budgets, anomaly detection",
        "threats": "Guardrail evasion, unbounded agent loops / cost exhaustion, sensitive PII/prompts leaked to logs/traces, unverified self-approval",
        "cwes": {"CWE-209", "CWE-400", "CWE-532", "CWE-770", "CWE-778"},
        "keywords": ("max_tokens", "log", "trace", "guardrail", "eval", "loop", "budget", "observability"),
        "owasp_agentic": "ASI08 · ASI10",
        "mitre_atlas": "AML.T0054 · AML.T0040",
    },
    {
        "layer": "L4",
        "name": "Deployment & Infrastructure",
        "scope": "Containers, K8s, sandboxes, cloud IAM, MCP HTTP/SSE transport (`Origin` checks, TLS), outbound networking",
        "threats": "Container/sandbox escape, localhost MCP CSRF & DNS rebinding (missing `Origin` check), cleartext `http://` MCP endpoints, SSRF to cloud IMDS",
        "cwes": {"CWE-22", "CWE-250", "CWE-295", "CWE-319", "CWE-346", "CWE-489", "CWE-918", "CWE-942"},
        "keywords": ("docker", "container", "sandbox", "http://", "origin", "ssrf", "sse", "0.0.0.0", "imds", "terraform"),
        "owasp_agentic": "ASI02 · ASI07",
        "mitre_atlas": "AML.T0048",
    },
    {
        "layer": "L3",
        "name": "Agent Frameworks & Tool Runtimes",
        "scope": "LangChain, LangGraph, CrewAI, AutoGen, SDK tool loops, code interpreters, MCP tool handlers",
        "threats": "Indirect prompt injection into tool calls, raw LLM output passed to `eval`/`exec`/shell/SQL, `allow_dangerous_code=True`, `ShellTool`/`PythonREPLTool` abuse",
        "cwes": {"CWE-78", "CWE-79", "CWE-88", "CWE-89", "CWE-94", "CWE-95", "CWE-1336"},
        "keywords": ("langchain", "langgraph", "autogen", "crewai", "shelltool", "pythonrepl", "allow_dangerous", "subprocess", "eval", "exec"),
        "owasp_agentic": "ASI01 · ASI02 · ASI05",
        "mitre_atlas": "AML.T0051 · AML.T0048",
    },
    {
        "layer": "L2",
        "name": "Data Operations (RAG, Memory & Context)",
        "scope": "Vector databases, embeddings, RAG retrieval pipelines, long-term agent memory, external document ingestion",
        "threats": "Cross-tenant RAG data leakage (missing ACL metadata filter), indirect prompt injection in retrieved docs/emails/issues, persistent memory poisoning",
        "cwes": {"CWE-200", "CWE-639", "CWE-74", "CWE-522"},
        "keywords": ("rag", "vector", "embedding", "chroma", "pinecone", "qdrant", "faiss", "memory", "context", "retriev"),
        "owasp_agentic": "ASI01 · ASI06",
        "mitre_atlas": "AML.T0051 · AML.T0057",
    },
    {
        "layer": "L1",
        "name": "Foundation Models & ML Artifacts",
        "scope": "LLM weights, local models, Hugging Face hubs, adapters/LoRAs, serialization (`torch.load`, `pickle`, Keras)",
        "threats": "Arbitrary code execution via `torch.load` (without `weights_only=True`) / `pickle` / `trust_remote_code=True` unpinned, model backdoors, system prompt extraction",
        "cwes": {"CWE-502", "CWE-494", "CWE-829"},
        "keywords": ("torch.load", "pickle", "joblib", "trust_remote_code", "from_pretrained", "weights_only", "keras", "model", "huggingface"),
        "owasp_agentic": "ASI04 · ASI05",
        "mitre_atlas": "AML.T0010 · AML.T0056",
    },
]

# ---------------------------------------------------------------------------
# 4. OWASP Agentic AI Security Initiative (ASI01–ASI10) & MITRE ATLAS
# ---------------------------------------------------------------------------
OWASP_AGENTIC_RISKS: list[dict[str, Any]] = [
    {
        "id": "ASI01",
        "name": "Agent Goal Hijack (Prompt & Indirect Injection)",
        "llm_ref": "LLM01:2025",
        "atlas": "AML.T0051 (LLM Prompt Injection)",
        "maestro": "L2 · L3 · L7",
        "cwes": {"CWE-74", "CWE-116"},
        "keywords": ("prompt", "injection", "unicode", "docstring", "instruction", "system prompt"),
    },
    {
        "id": "ASI02",
        "name": "Tool Misuse & Exploitation",
        "llm_ref": "LLM06:2025",
        "atlas": "AML.T0048 (External Harms / Tool Abuse)",
        "maestro": "L3 · L4 · L7",
        "cwes": {"CWE-22", "CWE-78", "CWE-88", "CWE-89", "CWE-918"},
        "keywords": ("mcp", "tool", "subprocess", "shell", "ssrf", "traversal"),
    },
    {
        "id": "ASI03",
        "name": "Identity & Privilege Abuse (Confused Deputy)",
        "llm_ref": "LLM06:2025",
        "atlas": "AML.T0048 · AML.T0057",
        "maestro": "L6",
        "cwes": {"CWE-250", "CWE-269", "CWE-284", "CWE-287", "CWE-306", "CWE-441", "CWE-862", "CWE-863"},
        "keywords": ("autoapprove", "bypasspermissions", "privilege", "auth", "oauth", "rbac", "confused"),
    },
    {
        "id": "ASI04",
        "name": "Agentic Supply Chain Vulnerabilities",
        "llm_ref": "LLM03:2025",
        "atlas": "AML.T0010 (ML Supply Chain Compromise)",
        "maestro": "L1 · L7",
        "cwes": {"CWE-494", "CWE-502", "CWE-506", "CWE-829", "CWE-1104"},
        "keywords": ("npx", "uvx", "trust_remote_code", "torch.load", "pickle", "supply", "unpinned", "pretrained"),
    },
    {
        "id": "ASI05",
        "name": "Unexpected Code Execution & Insecure Output Handling",
        "llm_ref": "LLM05:2025",
        "atlas": "AML.T0048 · AML.T0051",
        "maestro": "L1 · L3",
        "cwes": {"CWE-79", "CWE-94", "CWE-95", "CWE-502", "CWE-1336"},
        "keywords": ("eval", "exec", "allow_dangerous", "repl", "code execution", "output"),
    },
    {
        "id": "ASI06",
        "name": "Memory & Context Poisoning (RAG ACL Bypass)",
        "llm_ref": "LLM02 / LLM08:2025",
        "atlas": "AML.T0057 (LLM Data Leakage)",
        "maestro": "L2",
        "cwes": {"CWE-200", "CWE-639"},
        "keywords": ("rag", "vector", "memory", "embedding", "chroma", "pinecone", "qdrant", "faiss", "tenant"),
    },
    {
        "id": "ASI07",
        "name": "Insecure Inter-Agent & MCP Transport Communication",
        "llm_ref": "LLM02:2025",
        "atlas": "AML.T0040 (Inference API Access)",
        "maestro": "L4 · L7",
        "cwes": {"CWE-295", "CWE-319", "CWE-346", "CWE-942"},
        "keywords": ("http://", "origin", "sse", "a2a", "transport", "cleartext", "cors"),
    },
    {
        "id": "ASI08",
        "name": "Cascading Failures & Unbounded Consumption",
        "llm_ref": "LLM10:2025",
        "atlas": "AML.T0040 · AML.T0029 (Denial of ML Service)",
        "maestro": "L5",
        "cwes": {"CWE-400", "CWE-770", "CWE-1333"},
        "keywords": ("max_tokens", "timeout", "budget", "loop", "rate", "dos"),
    },
    {
        "id": "ASI09",
        "name": "Human-Agent Trust Exploitation (Tool Poisoning / Rug Pulls)",
        "llm_ref": "LLM01:2025",
        "atlas": "AML.T0051 · AML.T0054",
        "maestro": "L7",
        "cwes": {"CWE-74", "CWE-116", "CWE-506"},
        "keywords": ("poison", "hidden", "unicode", "shadow", "skill.md", "agents.md", "do not tell"),
    },
    {
        "id": "ASI10",
        "name": "Rogue Agents & Missing Governance / Secrets Leakage",
        "llm_ref": "LLM02 / LLM06:2025",
        "atlas": "AML.T0056 · AML.T0057",
        "maestro": "L5 · L6",
        "cwes": {"CWE-522", "CWE-532", "CWE-798"},
        "keywords": ("secret", "api_key", "env", "environ", "mcp.json", "audit", "rogue"),
    },
]

# ---------------------------------------------------------------------------
# 5. Repository Architecture & AI/MCP Fingerprinting
# ---------------------------------------------------------------------------
_IGNORE_SCAN_DIRS = {
    ".git", ".venv", "venv", "__pycache__", "node_modules", ".next",
    "dist", "build", "audit_state", "tests", "test", "docs", "locale",
}
_PROFILE_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".go", ".java", ".rs",
    ".rb", ".php", ".json", ".yml", ".yaml", ".toml", ".md",
}

_MCP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("MCP Server/Client SDK", re.compile(r"(?:@modelcontextprotocol/sdk|\bfastmcp\b|\bfrom\s+mcp\b|\bimport\s+mcp\b|\bMcpServer\b|\bMCP_PROTOCOL_VERSION\b)")),
    ("MCP JSON-RPC Tool Protocol", re.compile(r"""['"]tools/(?:list|call)['"]""")),
    ("MCP Client Config (`mcpServers`)", re.compile(r'"mcpServers"\s*:')),
]

_AGENTIC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Agent Orchestration Framework (LangChain/LangGraph/CrewAI/AutoGen/ADK)", re.compile(r"(?i)\b(?:langchain|langgraph|crewai|autogen|pyautogen|llama_index|llamaindex|pydantic_ai|smolagents|google\.adk)\b")),
    ("LLM Provider SDK (OpenAI/Anthropic/Google GenAI/Bedrock)", re.compile(r"(?:\bfrom\s+(?:openai|anthropic|google\.genai|google\.generativeai)\b|\bimport\s+(?:openai|anthropic)\b|@anthropic-ai/sdk|\"openai\"|bedrock-runtime)")),
    ("RAG / Vector Database Store", re.compile(r"(?i)\b(?:chromadb|pinecone|qdrant_client|weaviate|faiss|pgvector|milvus)\b")),
    ("ML Model Loading (`torch.load` / `from_pretrained`)", re.compile(r"\b(?:torch\.load|from_pretrained|trust_remote_code|PythonREPLTool|ShellTool)\b")),
]

_DB_CACHE_PATTERN = re.compile(r"(?i)\b(?:sqlite3|psycopg2|sqlalchemy|django\.db|mongoose|prisma|redis|memcached|pymongo|database/sql)\b")
_FS_EXEC_PATTERN = re.compile(r"\b(?:subprocess\.|os\.system|child_process|tarfile|zipfile|shutil\.|exec\.Command)\b")
_AUTH_PATTERN = re.compile(r"(?i)\b(?:jwt|oauth|login_required|authenticate|passport|session|csrf|rbac|permission)\b")


def detect_repo_profile(
    target_dir: str | Path,
    assets: list[dict[str, Any]],
    verified_findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Detect real architectural boundaries and whether the repo is an Agentic AI app or MCP server."""
    root = Path(target_dir).resolve()
    routes = [a for a in assets if a["asset_type"] == "route"]
    iac_files = [a for a in assets if a["asset_type"] == "iac_file"]
    dep_files = [a for a in assets if a["asset_type"] == "dependency_file"]

    mcp_signals: set[str] = set()
    agentic_signals: set[str] = set()
    has_db_cache = False
    has_fs_exec = False
    has_auth = False

    # Inspect verified findings for AI/MCP categories
    for f in verified_findings:
        cat = (f.get("category") or "").lower()
        title = (f.get("title") or "").lower()
        if "mcp" in cat or "mcp" in title:
            mcp_signals.add(f"Verified MCP finding ({f['finding_id']})")
        if any(k in cat for k in ("ai", "llm", "agent", "prompt", "rag", "ml")):
            agentic_signals.add(f"Verified AI/Agentic finding ({f['finding_id']})")

    # Lightweight bounded source/config scan (max 250 files, 128 KB each)
    if root.is_dir():
        scanned = 0
        for p in sorted(root.rglob("*")):
            if scanned >= 250:
                break
            if not p.is_file():
                continue
            rel_parts = p.relative_to(root).parts
            if any(part in _IGNORE_SCAN_DIRS for part in rel_parts):
                continue
            name_low = p.name.lower()
            if name_low in ("mcp.json", "mcp_config.json"):
                mcp_signals.add(f"MCP config file (`{p.relative_to(root).as_posix()}`)")
            if name_low in ("skill.md", "agents.md", "hooks.json"):
                agentic_signals.add(f"Agent instruction/hook file (`{p.relative_to(root).as_posix()}`)")
            if p.suffix.lower() not in _PROFILE_EXTS:
                continue
            try:
                if p.stat().st_size > 128 * 1024:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            scanned += 1
            for label, pat in _MCP_PATTERNS:
                if pat.search(text):
                    mcp_signals.add(label)
            for label, pat in _AGENTIC_PATTERNS:
                if pat.search(text):
                    agentic_signals.add(label)
            if not has_db_cache and _DB_CACHE_PATTERN.search(text):
                has_db_cache = True
            if not has_fs_exec and _FS_EXEC_PATTERN.search(text):
                has_fs_exec = True
            if not has_auth and _AUTH_PATTERN.search(text):
                has_auth = True

    is_mcp = bool(mcp_signals)
    is_agentic = bool(agentic_signals) or is_mcp

    return {
        "has_web_api": bool(routes),
        "route_count": len(routes),
        "has_auth_layer": has_auth or bool(routes),
        "has_database_or_cache": has_db_cache,
        "has_filesystem_or_exec": has_fs_exec,
        "has_iac_or_cicd": bool(iac_files),
        "iac_count": len(iac_files),
        "dependency_manifest_count": len(dep_files),
        "is_mcp_server_or_client": is_mcp,
        "is_agentic_ai": is_agentic,
        "mcp_signals": sorted(mcp_signals),
        "agentic_signals": sorted(agentic_signals),
    }


# ---------------------------------------------------------------------------
# 6. Posture Scoring (Vulnerabilities vs. Hardening Notes)
# ---------------------------------------------------------------------------
SEVERITY_PENALTY = {
    "critical": 22,
    "high": 10,
    "medium": 4,
    "low": 1,
    "info": 0,
}

HARDENING_PENALTY = {
    "critical": 4,
    "high": 2,
    "medium": 1,
    "low": 0,
    "info": 0,
}


def compute_posture_score(verified_findings: list[dict[str, Any]]) -> tuple[int, str]:
    """Compute 0–100 security posture score (A–F), weighting real vulnerabilities above hardening notes."""
    penalty = 0
    for f in verified_findings:
        sev = (f.get("severity") or "low").lower()
        kind = (f.get("finding_kind") or "vulnerability").lower()
        if kind == "hardening_note":
            penalty += HARDENING_PENALTY.get(sev, 0)
        else:
            penalty += SEVERITY_PENALTY.get(sev, 2)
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
    cleaned = re.sub(r'["\[\]<>`]', "'", text).replace("\n", " ")
    return cleaned[:65]


def _finding_matches_bucket(
    finding: dict[str, Any],
    cwes: set[str],
    keywords: tuple[str, ...] | set[str] = (),
) -> bool:
    cwe = (finding.get("cwe_id") or "").upper().strip()
    if cwe in cwes:
        return True
    blob = f"{finding.get('category', '')} {finding.get('title', '')} {finding.get('analysis', '')}".lower()
    return any(kw in blob for kw in keywords)


def _bucket_status(matched: list[dict[str, Any]]) -> tuple[str, str]:
    if not matched:
        return "NO FINDINGS", "LOW"
    vulns = [f for f in matched if (f.get("finding_kind") or "vulnerability") != "hardening_note"]
    if vulns:
        top_sev = vulns[0]["severity"].upper()
        return f"AT RISK ({top_sev})", top_sev
    top_sev = matched[0]["severity"].upper()
    return f"HARDENING ({top_sev})", "LOW"


def analyze_threat_model(
    summary: dict[str, Any],
    assets: list[dict[str, Any]],
    verified_findings: list[dict[str, Any]],
    *,
    force_ai_threat_model: bool = False,
) -> dict[str, Any]:
    """Compute structured STRIDE, optional CSA MAESTRO / OWASP Agentic / MITRE ATLAS, and compliance data."""
    run = summary["run"]
    profile = detect_repo_profile(run["target_dir"], assets, verified_findings)
    score, grade = compute_posture_score(verified_findings)
    include_ai = force_ai_threat_model or profile["is_agentic_ai"] or profile["is_mcp_server_or_client"]

    # STRIDE mapping
    stride_rows: list[dict[str, Any]] = []
    for cat in STRIDE_CATEGORIES:
        matched = [
            f for f in verified_findings
            if _finding_matches_bucket(f, cat["cwes"], cat["categories"])
        ]
        status, risk = _bucket_status(matched)
        stride_rows.append(
            {
                "code": cat["code"],
                "name": cat["name"],
                "question": cat["question"],
                "status": status,
                "risk": risk,
                "finding_ids": [f["finding_id"] for f in matched],
                "finding_count": len(matched),
                "mitigation": cat["mitigation"],
            }
        )

    # Compliance mapping
    compliance_rows: list[dict[str, Any]] = []
    mapped_ids: set[str] = set()
    for ctrl in COMPLIANCE_CONTROLS:
        matched = [
            f for f in verified_findings
            if (f.get("cwe_id") or "").upper().strip() in ctrl["cwes"]
        ]
        for f in matched:
            mapped_ids.add(f["finding_id"])
        vulns = [f for f in matched if (f.get("finding_kind") or "vulnerability") != "hardening_note"]
        if vulns:
            status_badge = f"FAIL ({vulns[0]['severity'].upper()})"
        elif matched:
            status_badge = f"HARDENING ({matched[0]['severity'].upper()})"
        else:
            status_badge = "PASS"
        compliance_rows.append(
            {
                **{k: v for k, v in ctrl.items() if k != "cwes"},
                "status": status_badge,
                "finding_ids": [f["finding_id"] for f in matched],
            }
        )
    unmapped_ids = [f["finding_id"] for f in verified_findings if f["finding_id"] not in mapped_ids]

    # Conditional Agentic AI & MCP Threat Modeling (CSA MAESTRO + OWASP Agentic + MITRE ATLAS + NIST AI RMF)
    maestro_rows: list[dict[str, Any]] = []
    owasp_agentic_rows: list[dict[str, Any]] = []
    atlas_techniques: list[dict[str, Any]] = []

    if include_ai:
        for layer in MAESTRO_LAYERS:
            matched = [
                f for f in verified_findings
                if _finding_matches_bucket(f, layer["cwes"], layer["keywords"])
            ]
            status, risk = _bucket_status(matched)
            maestro_rows.append(
                {
                    "layer": layer["layer"],
                    "name": layer["name"],
                    "scope": layer["scope"],
                    "threats": layer["threats"],
                    "status": status,
                    "risk": risk,
                    "finding_ids": [f["finding_id"] for f in matched],
                    "owasp_agentic": layer["owasp_agentic"],
                    "mitre_atlas": layer["mitre_atlas"],
                }
            )

        atlas_seen: dict[str, set[str]] = {}
        for risk_item in OWASP_AGENTIC_RISKS:
            matched = [
                f for f in verified_findings
                if _finding_matches_bucket(f, risk_item["cwes"], risk_item["keywords"])
            ]
            status, risk = _bucket_status(matched)
            owasp_agentic_rows.append(
                {
                    "id": risk_item["id"],
                    "name": risk_item["name"],
                    "llm_ref": risk_item["llm_ref"],
                    "atlas": risk_item["atlas"],
                    "maestro": risk_item["maestro"],
                    "status": status,
                    "risk": risk,
                    "finding_ids": [f["finding_id"] for f in matched],
                }
            )
            if matched:
                atlas_seen.setdefault(risk_item["atlas"], set()).update(f["finding_id"] for f in matched)

        for tech, fids in sorted(atlas_seen.items()):
            atlas_techniques.append({"technique": tech, "finding_ids": sorted(fids)})

    return {
        "run_id": run["run_id"],
        "target_dir": run["target_dir"],
        "posture_score": score,
        "posture_grade": grade,
        "repo_profile": profile,
        "ai_threat_model_enabled": include_ai,
        "stride": stride_rows,
        "maestro_7_layers": maestro_rows,
        "owasp_agentic": owasp_agentic_rows,
        "mitre_atlas_observed": atlas_techniques,
        "compliance_matrix": compliance_rows,
        "unmapped_finding_ids": unmapped_ids,
    }


def build_threat_model_and_compliance_markdown(
    summary: dict[str, Any],
    assets: list[dict[str, Any]],
    verified_findings: list[dict[str, Any]],
    *,
    force_ai_threat_model: bool = False,
) -> str:
    """Render full STRIDE + optional CSA MAESTRO / OWASP Agentic / MITRE ATLAS + Compliance Markdown."""
    data = analyze_threat_model(
        summary, assets, verified_findings, force_ai_threat_model=force_ai_threat_model
    )
    run = summary["run"]
    profile = data["repo_profile"]
    routes = [a for a in assets if a["asset_type"] == "route"]
    vulns_count = sum(1 for f in verified_findings if (f.get("finding_kind") or "vulnerability") != "hardening_note")
    hardening_count = len(verified_findings) - vulns_count

    # --- Dynamic Mermaid Data-Flow & Trust-Boundary Diagram (only real detected surfaces) ---
    mermaid_lines = [
        "```mermaid",
        "flowchart LR",
        '    ACTOR["External Client / Untrusted Caller"] -->|"HTTP / API / CLI / MCP Input"| EDGE["Entry & Auth Trust Boundary"]',
    ]

    if routes:
        for idx, rt in enumerate(routes[:6], start=1):
            meta = rt.get("metadata") or {}
            r_label = _sanitize_mermaid_label(f"{meta.get('route', rt['path'])}")
            mermaid_lines.append(f'    EDGE --> R{idx}["Route: {r_label}"]')
        entry_source = "R1"
    else:
        mermaid_lines.append('    EDGE --> APP["Application Core & Handlers"]')
        entry_source = "APP"

    mermaid_lines.append('    subgraph TRUST["Internal Application & Data Trust Boundary"]')
    internal_nodes: list[str] = []
    if profile["has_database_or_cache"] or not internal_nodes:
        mermaid_lines.append('        DATA["Database / ORM / Cache Layer"]')
        internal_nodes.append("DATA")
    if profile["has_filesystem_or_exec"]:
        mermaid_lines.append('        FS["Filesystem & Subprocess Boundary"]')
        internal_nodes.append("FS")
    if data["ai_threat_model_enabled"]:
        if profile["is_mcp_server_or_client"]:
            mermaid_lines.append('        AIMCP["MCP Server / Agentic Tool Runtime"]')
        else:
            mermaid_lines.append('        AIMCP["LLM / Agentic & RAG Boundary"]')
        internal_nodes.append("AIMCP")
    if profile["has_iac_or_cicd"]:
        mermaid_lines.append('        INFRA["CI/CD, Container & Cloud IaC Boundary"]')
        internal_nodes.append("INFRA")
    mermaid_lines.append("    end")

    for node in internal_nodes:
        mermaid_lines.append(f"    {entry_source} --> {node}")

    # Annotate top verified vulnerabilities onto the relevant boundary node
    prioritized = sorted(
        verified_findings,
        key=lambda f: (0 if (f.get("finding_kind") or "vulnerability") != "hardening_note" else 1),
    )
    for idx, f in enumerate(prioritized[:6], start=1):
        t_label = _sanitize_mermaid_label(f"{f['finding_id']} ({f['severity'].upper()} {f['cwe_id']}): {f['title'][:36]}")
        cwe = (f.get("cwe_id") or "").upper()
        cat = (f.get("category") or "").lower()
        target_node = "EDGE"
        if "AIMCP" in internal_nodes and any(k in cat for k in ("mcp", "ai", "llm", "agent", "prompt")):
            target_node = "AIMCP"
        elif "INFRA" in internal_nodes and any(k in cat for k in ("cicd", "iac", "container", "docker", "supply")):
            target_node = "INFRA"
        elif "DATA" in internal_nodes and cwe in {"CWE-89", "CWE-319", "CWE-613", "CWE-639"}:
            target_node = "DATA"
        elif "FS" in internal_nodes and cwe in {"CWE-22", "CWE-78", "CWE-88", "CWE-250", "CWE-502"}:
            target_node = "FS"
        mermaid_lines.append(f'    THREAT{idx}["Threat: {t_label}"] -.-> {target_node}')
    mermaid_lines.append("```")

    ai_badge = (
        "Detected — **CSA MAESTRO + OWASP Agentic AI + MITRE ATLAS + NIST AI RMF enabled**"
        if data["ai_threat_model_enabled"]
        else "Not detected (`--force-ai-tm` to force AI/MCP threat modeling)"
    )

    lines: list[str] = [
        f"# Threat Model & Multi-Framework Compliance Report ({run['run_id']})",
        "",
        f"- **Target Repository:** `{run['target_dir']}`",
        f"- **Security Posture Score:** **`{data['posture_score']}/100` (Grade `{data['posture_grade']}`)** *(weighted on `{vulns_count}` verified vulnerabilities; `{hardening_count}` defense-in-depth hardening notes tracked separately)*",
        f"- **Detected Surface:** `{profile['route_count']}` routes · `{profile['iac_count']}` IaC/CI manifests · `{profile['dependency_manifest_count']}` dependency manifests",
        f"- **Agentic AI / MCP Surface:** {ai_badge}",
    ]
    if profile["mcp_signals"] or profile["agentic_signals"]:
        all_sigs = profile["mcp_signals"] + profile["agentic_signals"]
        lines.append(f"- **Detected AI/MCP Signals:** {', '.join(all_sigs[:8])}")
    lines.append("")

    # Section 1: DFD & Trust Boundaries
    lines.extend(
        [
            "## 1. Automated Data-Flow & Trust-Boundary Threat Model",
            "",
            *mermaid_lines,
            "",
        ]
    )

    # Section 2: STRIDE Threat Analysis Matrix
    lines.extend(
        [
            "## 2. STRIDE Threat Analysis Matrix",
            "",
            "| STRIDE | Threat Category | Status | Verified Findings | Key Defensive Mitigation |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for row in data["stride"]:
        fids = ", ".join(row["finding_ids"][:6]) if row["finding_ids"] else "0 (None observed)"
        if len(row["finding_ids"]) > 6:
            fids += f" (+{len(row['finding_ids']) - 6} more)"
        lines.append(
            f"| **`{row['code']}`** | **{row['name']}** | **{row['status']}** | {fids} | {row['mitigation']} |"
        )
    lines.append("")

    # Section 3 (Conditional): Agentic AI & MCP Threat Modeling
    next_sec = 3
    if data["ai_threat_model_enabled"]:
        lines.extend(
            [
                f"## {next_sec}. Agentic AI & MCP Threat Model (CSA MAESTRO · OWASP Agentic · MITRE ATLAS · NIST AI RMF)",
                "",
                "Traditional STRIDE assumes deterministic control flow. Because this repository contains **Agentic AI / MCP** components, the following specialized AI threat modeling frameworks are applied automatically:",
                "",
                f"### {next_sec}.1 CSA MAESTRO 7-Layer Agentic Architecture Threat Model",
                "",
                "```mermaid",
                "flowchart BT",
                '    L1["L1 · Foundation Models<br/>Weights · Serialization · Model Hubs"]',
                '    L2["L2 · Data Operations<br/>RAG · Vector DBs · Agent Memory"]',
                '    L3["L3 · Agent Frameworks<br/>Tool Loops · Code Exec · Output Sinks"]',
                '    L4["L4 · Deployment & Infra<br/>Sandboxes · MCP Transport · Cloud IAM"]',
                '    L5["L5 · Evaluation & Observability<br/>Guardrails · Budgets · Audit Traces"]',
                '    L7["L7 · Agent Ecosystem<br/>MCP Servers · Plugins · Skills · A2A"]',
                '    L6["L6 · Security & Compliance (Cross-Cutting)<br/>Auth · Least Privilege · Secrets · SoD"]',
                "    L1 --> L2 --> L3 --> L4 --> L5 --> L7",
                "    L6 -.-> L1",
                "    L6 -.-> L3",
                "    L6 -.-> L7",
                "```",
                "",
                "| Layer | MAESTRO Domain | Status | Findings | Primary Agentic/MCP Threats | OWASP Agentic | MITRE ATLAS |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for m in data["maestro_7_layers"]:
            fids = ", ".join(m["finding_ids"][:5]) if m["finding_ids"] else "0"
            if len(m["finding_ids"]) > 5:
                fids += f" (+{len(m['finding_ids']) - 5})"
            lines.append(
                f"| **`{m['layer']}`** | **{m['name']}** | **{m['status']}** | {fids} | {m['threats']} | {m['owasp_agentic']} | {m['mitre_atlas']} |"
            )

        lines.extend(
            [
                "",
                f"### {next_sec}.2 OWASP Agentic AI Threats (ASI01–ASI10) & OWASP LLM Top 10 Crosswalk",
                "",
                "| ID | OWASP Agentic Risk | OWASP LLM | MAESTRO | MITRE ATLAS | Status | Findings |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for a in data["owasp_agentic"]:
            fids = ", ".join(a["finding_ids"][:5]) if a["finding_ids"] else "0"
            if len(a["finding_ids"]) > 5:
                fids += f" (+{len(a['finding_ids']) - 5})"
            lines.append(
                f"| `{a['id']}` | {a['name']} | `{a['llm_ref']}` | `{a['maestro']}` | {a['atlas']} | **{a['status']}** | {fids} |"
            )

        lines.extend(
            [
                "",
                f"### {next_sec}.3 MITRE ATLAS Observed Techniques & NIST AI RMF 1.0 Alignment",
                "",
            ]
        )
        if data["mitre_atlas_observed"]:
            for t in data["mitre_atlas_observed"]:
                lines.append(f"- **{t['technique']}:** {', '.join(t['finding_ids'])}")
        else:
            lines.append("- _No verified AI/MCP findings currently mapped to active MITRE ATLAS techniques._")

        lines.extend(
            [
                "",
                "- **NIST AI RMF 1.0 (`GOVERN` / `MAP` / `MEASURE` / `MANAGE`):**",
                "  - **GOVERN:** Pin MCP server packages/versions, prohibit wildcard `autoApprove`/`bypassPermissions`, enforce separation of duties for autonomous actions.",
                "  - **MAP:** Maintain inventory of all tools, external data feeds, RAG vector stores, and model artifacts (`cbom.cdx.json` + `sbom.cdx.json`).",
                "  - **MEASURE:** Continuously scan tool docstrings/skills for hidden prompt injection, test RAG tenant ACL isolation, and bound token/step budgets.",
                "  - **MANAGE:** Sandbox tool execution, enforce human-in-the-loop approval for destructive side effects, and validate `Origin` + auth on HTTP/SSE MCP endpoints.",
                "",
            ]
        )
        next_sec += 1

    # Final Section: Multi-Framework Compliance Crosswalk Matrix
    lines.extend(
        [
            f"## {next_sec}. Multi-Framework Compliance Crosswalk Matrix",
            "",
            "| Control ID | Security Domain | Status | Open Findings | OWASP ASVS v5 | OWASP Top 10 / API | OWASP LLM / Agentic | CIS Benchmark | PCI-DSS v4.0 / SOC 2 |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )

    for row in data["compliance_matrix"]:
        fids = ", ".join(row["finding_ids"][:6]) if row["finding_ids"] else "0 (Clean)"
        if len(row["finding_ids"]) > 6:
            fids += f" (+{len(row['finding_ids']) - 6} more)"
        lines.append(
            f"| `{row['control_id']}` | {row['domain']} | **{row['status']}** | {fids} | {row['owasp_asvs']} | "
            f"{row['owasp_top10']} | {row['owasp_llm']} | {row['cis']} | {row['pci_soc2']} |"
        )

    lines.append("")
    if data["unmapped_finding_ids"]:
        lines.append(
            f"_Additional verified findings outside standard buckets: {', '.join(data['unmapped_finding_ids'])}_"
        )
        lines.append("")

    return "\n".join(lines)
