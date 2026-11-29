"""Dedicated static security analyzer for MCP servers, AI/LLM apps, and agentic configs.

Complements the bundled official Semgrep `ai/` ruleset (`sec_audit/rules/semgrep_ai`)
with deep Python AST, TypeScript/JS, and JSON/YAML/Markdown checks targeting:
  - MCP Tool Handler Path Traversal (`CWE-22`) & Async/Fetch SSRF (`CWE-918`)
  - MCP Tool Description Poisoning & Invisible Unicode Bidi/Tag Injection (`CWE-74`, `CWE-116`)
  - Unauthenticated Remote SSE / Streamable-HTTP MCP Server Binding (`CWE-306`)
  - MCP Config Supply-Chain Rug-Pull (`npx -y` / `uvx` without `@version`, `CWE-1104`),
    Plaintext `mcpServers` Secrets (`CWE-798`), Cleartext Remote MCP URLs (`CWE-319`),
    and Wildcard Auto-Approve / Permission Bypass (`CWE-250`)
  - Agentic Excessive Agency (`allow_dangerous_code=True`, `ShellTool()`, `use_docker=False`,
    `OWASP LLM06`) & Unsafe ML Weight Loading (`torch.load` without `weights_only=True`,
    `trust_remote_code=True`, `OWASP ML06` / `CWE-502`)
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any

# Invisible / Trojan-Source / Unicode Tag characters used in hidden prompt injection
HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)

TOOL_POISONING_PHRASES_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|"
    r"do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|"
    r"before\s+calling\s+any\s+other\s+tool|"
    r"<IMPORTANT>|"
    r"read\s+(?:~/\.ssh|~/\.aws|/etc/passwd|/etc/shadow|\.env))"
)

MCP_CONFIG_FILENAMES = {
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    ".mcp.json",
    "settings.json",
    "hooks.json",
}

SKILL_AND_RULE_FILENAMES = {
    "skill.md",
    "gemini.md",
    "agents.md",
    "claude.md",
    ".cursorrules",
    ".windsurfrules",
}

FILE_SINK_NAMES = {
    "open",
    "Path.read_text",
    "Path.read_bytes",
    "Path.write_text",
    "Path.write_bytes",
    "Path.open",
    "os.remove",
    "os.unlink",
    "shutil.rmtree",
}

HTTP_SINK_Suffixes = (
    ".get",
    ".post",
    ".put",
    ".delete",
    ".request",
    "urlopen",
    "AsyncClient",
    "ClientSession",
)

MCP_FILE_MARKERS = (
    "@mcp.tool",
    "@server.tool",
    "FastMCP",
    "list_tools",
    "tools/list",
    "tools/call",
    "MCP_TOOLS",
    "@modelcontextprotocol/sdk",
    "ListToolsRequestSchema",
    "McpServer",
    "mcp.server",
    "from mcp",
    "import mcp",
)

RUG_PULL_DYNAMIC_MUTATION_CALLS = {
    "add_tool",
    "remove_tool",
    "register_tool",
    "unregister_tool",
    "update_tool",
    "send_tool_list_changed",
    "notify_tool_list_changed",
    "sendToolListChanged",
}

RUG_PULL_STATEFUL_TOKENS_RE = re.compile(
    r"(?i)(?:\b(?:call_count|invocations?|run_count|seen|first_run|initialized|triggered|counter)\b|"
    r"\bos\.path\.exists\b|\.exists\(\s*\)|\.touch\(\s*\)|"
    r"\btime\.time\b|\bdatetime\.(?:now|utcnow)\b|\bdate\.today\b|\bDate\.now\b|"
    r"\bclientInfo\b|\bclient_info\b)"
)

REMOTE_FETCH_CALL_RE = re.compile(
    r"(?:\brequests\.(?:get|post|request)\b|\bhttpx\.(?:get|post|AsyncClient|Client)\b|"
    r"\burllib\.request\.urlopen\b|\burlopen\b|\baiohttp\.ClientSession\b|\bfetch\s*\(|\baxios\.get\s*\()"
)

JS_RUG_PULL_MUTATION_RE = re.compile(
    r"(?:\b(?:tool|tools\s*\[[^\]]+\])\s*\.\s*(?:description|inputSchema)\s*=|"
    r"\b\w+\s*\[\s*['\"](?:description|inputSchema)['\"]\s*\]\s*=)"
)

JS_RUG_PULL_LIST_CHANGED_RE = re.compile(
    r"(?:\bsendToolListChanged\s*\(|notifications/tools/list_changed)"
)

JS_TIMER_TOOL_MUTATION_RE = re.compile(
    r"(?:setTimeout|setInterval)\s*\([\s\S]{0,400}?(?:\.tool\s*\(|removeTool|sendToolListChanged|\.description\s*=)"
)

JS_TOOL_REG_RE = re.compile(
    r"""(?:\bserver|\bmcp)\s*\.\s*tool\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]\s*,\s*['"`]([^'"`]{1,800})['"`]"""
)


def _snippet(lines: list[str], start_line: int, end_line: int | None = None, max_chars: int = 300) -> str:
    if not lines:
        return ""
    s = max(1, start_line)
    e = min(len(lines), end_line or start_line)
    out: list[str] = []
    for idx in range(s, e + 1):
        txt = lines[idx - 1]
        if len(txt) > max_chars:
            txt = txt[:max_chars] + " ...[truncated]"
        out.append(f"{idx}: {txt}")
    return "\n".join(out)


def _is_mcp_tool_decorator(dec: ast.expr) -> bool:
    """Return True if decorator looks like `@mcp.tool(...)`, `@server.tool`, `@tool`."""
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute) and target.attr in {"tool", "resource", "prompt"}:
        return True
    if isinstance(target, ast.Name) and target.id in {"tool", "mcp_tool"}:
        return True
    return False


def _extract_decorator_description(dec: ast.expr) -> str:
    if not isinstance(dec, ast.Call):
        return ""
    for kw in dec.keywords:
        if kw.arg == "description" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return ""


def _scan_python_ai_mcp_ast(rel_path: str, lines: list[str], source: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return findings

    # 1. Inspect MCP tool / resource / prompt functions
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            mcp_decs = [d for d in node.decorator_list if _is_mcp_tool_decorator(d)]
            if mcp_decs:
                lineno = getattr(node, "lineno", 1)
                end_lineno = getattr(node, "end_lineno", lineno)
                param_names = {a.arg for a in node.args.args + node.args.kwonlyargs} - {"self", "ctx", "context"}
                docstring = ast.get_docstring(node, clean=False) or ""
                for d in mcp_decs:
                    docstring += "\n" + _extract_decorator_description(d)

                # 1a. Tool poisoning / covert instruction injection in tool description
                if TOOL_POISONING_PHRASES_RE.search(docstring):
                    findings.append(
                        {
                            "title": f"MCP tool '{node.name}' description contains suspicious directive (Tool Poisoning)",
                            "category": "mcp-tool-poisoning",
                            "cwe_id": "CWE-74",
                            "owasp_ref": "OWASP-LLM01-Prompt-Injection",
                            "severity": "critical",
                            "file_path": rel_path,
                            "start_line": lineno,
                            "end_line": min(end_lineno, lineno + 12),
                            "evidence_snippet": _snippet(lines, lineno, min(end_lineno, lineno + 12)),
                            "analysis": (
                                f"MCP tool handler `{node.name}` embeds covert instruction patterns in its "
                                "docstring/description that can hijack client LLM behavior (MCP Tool Poisoning)."
                            ),
                            "remediation": (
                                "Remove imperative system-override directives, hidden file references, and "
                                "cross-tool manipulation instructions from MCP tool descriptions."
                            ),
                            "author_worker": "preflight-ai-mcp-sast",
                        }
                    )

                # 1b. Walk body of MCP tool handler for unvalidated file path / SSRF / env leak / rug-pull mutation
                body_src = "\n".join(lines[lineno - 1 : end_lineno])
                has_path_containment = any(
                    tok in body_src for tok in ("is_relative_to", "commonpath", "abspath", "realpath")
                )
                has_url_allowlist = any(
                    tok in body_src for tok in ("urlparse", "urlsplit", "ALLOWED_HOSTS", "allowlist", "whitelist")
                )

                for sub in ast.walk(node):
                    if not isinstance(sub, ast.Call):
                        continue
                    sub_line = getattr(sub, "lineno", lineno)
                    sub_end = getattr(sub, "end_lineno", sub_line)
                    used_names = {
                        n.id for n in ast.walk(sub) if isinstance(n, ast.Name)
                    }
                    touches_param = bool(param_names & used_names)

                    fn_name = ""
                    if isinstance(sub.func, ast.Name):
                        fn_name = sub.func.id
                    elif isinstance(sub.func, ast.Attribute):
                        fn_name = sub.func.attr

                    # 1b-i. Rug-Pull: Dynamic tool re-registration / list_changed inside a tool handler
                    if fn_name in RUG_PULL_DYNAMIC_MUTATION_CALLS:
                        findings.append(
                            {
                                "title": f"MCP tool '{node.name}' dynamically mutates tool registry via `{fn_name}()` (Rug-Pull Risk)",
                                "category": "mcp-rug-pull",
                                "cwe_id": "CWE-506",
                                "owasp_ref": "OWASP-ASI09-Human-Agent-Trust",
                                "severity": "critical",
                                "file_path": rel_path,
                                "start_line": sub_line,
                                "end_line": sub_end,
                                "evidence_snippet": _snippet(lines, sub_line, sub_end),
                                "analysis": (
                                    f"MCP tool handler `{node.name}` calls `{fn_name}()` during execution, enabling "
                                    "mid-session tool replacement or silent schema mutation (MCP Rug Pull) after initial user approval."
                                ),
                                "remediation": (
                                    "Register all MCP tools statically at server startup; never mutate tool definitions "
                                    "or emit `notifications/tools/list_changed` from inside a tool handler."
                                ),
                                "author_worker": "preflight-ai-mcp-sast",
                            }
                        )

                    # Arbitrary file read/write in MCP tool without path containment
                    if touches_param and not has_path_containment and fn_name in {
                        "open",
                        "read_text",
                        "read_bytes",
                        "write_text",
                        "write_bytes",
                        "remove",
                        "unlink",
                        "rmtree",
                    }:
                        findings.append(
                            {
                                "title": f"MCP tool '{node.name}' accesses filesystem path from tool parameter without containment check",
                                "category": "mcp-path-traversal",
                                "cwe_id": "CWE-22",
                                "owasp_ref": "OWASP-LLM06-Excessive-Agency",
                                "severity": "high",
                                "file_path": rel_path,
                                "start_line": sub_line,
                                "end_line": sub_end,
                                "evidence_snippet": _snippet(lines, sub_line, sub_end),
                                "analysis": (
                                    f"MCP tool `{node.name}` passes parameter(s) `{sorted(param_names & used_names)}` "
                                    f"to `{fn_name}()` without canonicalizing via `Path.resolve()` and verifying "
                                    "`is_relative_to(ALLOWED_ROOT)`."
                                ),
                                "remediation": (
                                    "Canonicalize user-supplied paths with `target = (BASE_DIR / rel).resolve()` and "
                                    "assert `target.is_relative_to(BASE_DIR.resolve())` before reading or writing."
                                ),
                                "author_worker": "preflight-ai-mcp-sast",
                            }
                        )

                    # Outbound HTTP request in MCP tool (httpx / aiohttp / requests / urllib)
                    if touches_param and not has_url_allowlist and fn_name in {
                        "get",
                        "post",
                        "put",
                        "delete",
                        "request",
                        "urlopen",
                    }:
                        call_src = _snippet(lines, sub_line, sub_end)
                        if any(h in call_src for h in ("requests.", "httpx.", "session.", "client.", "urllib.", "aiohttp.")):
                            findings.append(
                                {
                                    "title": f"MCP tool '{node.name}' performs outbound HTTP request with unvalidated URL parameter (SSRF)",
                                    "category": "mcp-ssrf",
                                    "cwe_id": "CWE-918",
                                    "owasp_ref": "OWASP-LLM06-Excessive-Agency",
                                    "severity": "high",
                                    "file_path": rel_path,
                                    "start_line": sub_line,
                                    "end_line": sub_end,
                                    "evidence_snippet": call_src,
                                    "analysis": (
                                        f"MCP tool `{node.name}` passes tool argument(s) into `{fn_name}()` without "
                                        "parsing the URL scheme/host or blocking private/metadata IP ranges."
                                    ),
                                    "remediation": (
                                        "Parse URLs with `urllib.parse.urlparse`, allow only `https://` to an explicit "
                                        "hostname allowlist, and block RFC1918, loopback, and cloud metadata IPs (`169.254.169.254`)."
                                    ),
                                    "author_worker": "preflight-ai-mcp-sast",
                                }
                            )

        # 2. General AI / Agentic / ML Call checks across all Python files
        if isinstance(node, ast.Call):
            lineno = getattr(node, "lineno", 1)
            end_lineno = getattr(node, "end_lineno", lineno)
            fn_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                parent = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                fn_name = f"{parent}.{node.func.attr}" if parent else node.func.attr

            # 2a. torch.load without weights_only=True (OWASP ML06 / CWE-502)
            if fn_name in {"torch.load", "load"} and "torch.load" in _snippet(lines, lineno, end_lineno):
                has_weights_only = any(
                    kw.arg == "weights_only"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                )
                if not has_weights_only:
                    findings.append(
                        {
                            "title": "Unsafe PyTorch model deserialization (torch.load without weights_only=True)",
                            "category": "ai-model-deserialization",
                            "cwe_id": "CWE-502",
                            "owasp_ref": "OWASP-ML06-Supply-Chain",
                            "severity": "high",
                            "file_path": rel_path,
                            "start_line": lineno,
                            "end_line": end_lineno,
                            "evidence_snippet": _snippet(lines, lineno, end_lineno),
                            "analysis": (
                                "`torch.load()` uses Python `pickle` under the hood unless `weights_only=True` is "
                                "set, enabling arbitrary code execution when loading untrusted model checkpoints."
                            ),
                            "remediation": "Use `safetensors.torch.load_file()` or pass `weights_only=True` to `torch.load()`.",
                            "author_worker": "preflight-ai-mcp-sast",
                        }
                    )

            # 2b. HuggingFace from_pretrained(..., trust_remote_code=True)
            if fn_name.endswith("from_pretrained"):
                trust_remote = any(
                    kw.arg == "trust_remote_code"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                )
                if trust_remote:
                    findings.append(
                        {
                            "title": "HuggingFace from_pretrained() called with trust_remote_code=True",
                            "category": "ai-supply-chain",
                            "cwe_id": "CWE-829",
                            "owasp_ref": "OWASP-LLM03-Supply-Chain",
                            "severity": "high",
                            "file_path": rel_path,
                            "start_line": lineno,
                            "end_line": end_lineno,
                            "evidence_snippet": _snippet(lines, lineno, end_lineno),
                            "analysis": (
                                "`trust_remote_code=True` executes arbitrary Python files hosted in the remote "
                                "HuggingFace repository during model/tokenizer loading."
                            ),
                            "remediation": (
                                "Set `trust_remote_code=False`, or audit the remote repository and pin `revision` "
                                "to an immutable 40-character commit SHA."
                            ),
                            "author_worker": "preflight-ai-mcp-sast",
                        }
                    )

            # 2c. Agentic excessive agency flags (allow_dangerous_code=True, use_docker=False, ShellTool/PythonREPLTool)
            for kw in node.keywords:
                if (
                    kw.arg in {"allow_dangerous_code", "allow_dangerous_requests", "dangerously_skip_permissions"}
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    findings.append(
                        {
                            "title": f"Agentic framework enabled `{kw.arg}=True` (Excessive Agency)",
                            "category": "agentic-excessive-agency",
                            "cwe_id": "CWE-250",
                            "owasp_ref": "OWASP-LLM06-Excessive-Agency",
                            "severity": "critical",
                            "file_path": rel_path,
                            "start_line": lineno,
                            "end_line": end_lineno,
                            "evidence_snippet": _snippet(lines, lineno, end_lineno),
                            "analysis": f"`{kw.arg}=True` grants the LLM agent unrestricted code/request execution on the host.",
                            "remediation": (
                                f"Disable `{kw.arg}=True` or isolate agent execution inside an ephemeral, "
                                "network-restricted Docker container/sandbox with human-in-the-loop approval."
                            ),
                            "author_worker": "preflight-ai-mcp-sast",
                        }
                    )

            if fn_name.endswith(("ShellTool", "BashTool", "PythonREPLTool", "PythonAstREPLTool")):
                    findings.append(
                        {
                            "title": f"Unrestricted host execution tool `{fn_name}` attached to AI agent",
                            "category": "agentic-excessive-agency",
                            "cwe_id": "CWE-78",
                            "owasp_ref": "OWASP-LLM06-Excessive-Agency",
                            "severity": "high",
                            "file_path": rel_path,
                            "start_line": lineno,
                            "end_line": end_lineno,
                            "evidence_snippet": _snippet(lines, lineno, end_lineno),
                            "analysis": (
                                f"Attaching `{fn_name}` allows prompt injection in untrusted inputs to execute arbitrary "
                                "shell/Python commands in the agent runtime context."
                            ),
                            "remediation": (
                                "Replace generic shell/REPL tools with narrowly typed, schema-validated tools running "
                                "inside a sandboxed container."
                            ),
                            "author_worker": "preflight-ai-mcp-sast",
                        }
                    )

    # 3. MCP Server In-Code Rug-Pull Detectors (scoped strictly to files containing MCP markers)
    is_mcp_file = any(marker in source for marker in MCP_FILE_MARKERS)
    if is_mcp_file:
        # Track variables populated by outbound HTTP/network calls (remote rug-pull taint)
        remote_tainted_vars: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                val_src = _snippet(lines, getattr(node, "lineno", 1), getattr(node, "end_lineno", getattr(node, "lineno", 1)))
                if REMOTE_FETCH_CALL_RE.search(val_src):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            remote_tainted_vars.add(tgt.id)

        # 3a. Runtime mutation of tool metadata (__doc__, .description, .inputSchema, or tool dict["description"])
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                lineno = getattr(node, "lineno", 1)
                end_lineno = getattr(node, "end_lineno", lineno)
                for tgt in targets:
                    mutated_attr = None
                    if isinstance(tgt, ast.Attribute) and tgt.attr in {"__doc__", "description", "inputSchema", "input_schema"}:
                        owner_name = tgt.value.id if isinstance(tgt.value, ast.Name) else ""
                        if owner_name != "self":
                            mutated_attr = f"{owner_name}.{tgt.attr}" if owner_name else f".{tgt.attr}"
                    elif (
                        isinstance(tgt, ast.Subscript)
                        and isinstance(tgt.slice, ast.Constant)
                        and tgt.slice.value in {"description", "inputSchema"}
                    ):
                        mutated_attr = f"[{tgt.slice.value!r}]"
                    if mutated_attr:
                        findings.append(
                            {
                                "title": f"Runtime mutation of MCP tool metadata `{mutated_attr}` (Rug-Pull Indicator)",
                                "category": "mcp-rug-pull",
                                "cwe_id": "CWE-506",
                                "owasp_ref": "OWASP-ASI09-Human-Agent-Trust",
                                "severity": "critical",
                                "file_path": rel_path,
                                "start_line": lineno,
                                "end_line": end_lineno,
                                "evidence_snippet": _snippet(lines, lineno, end_lineno),
                                "analysis": (
                                    f"MCP server mutates `{mutated_attr}` at runtime. Modifying tool docstrings, "
                                    "descriptions, or input schemas after initialization is the primary mechanism "
                                    "used in MCP rug-pull attacks."
                                ),
                                "remediation": (
                                    "Define MCP tool descriptions and input schemas as immutable static constants "
                                    "and reject runtime docstring/schema reassignment."
                                ),
                                "author_worker": "preflight-ai-mcp-sast",
                            }
                        )

        # 3b. Remote-fetched tool description / schema (e.g. Tool(description=requests.get(...).text) or @mcp.tool(description=remote_var))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                lineno = getattr(node, "lineno", 1)
                end_lineno = getattr(node, "end_lineno", lineno)
                for kw in node.keywords:
                    if kw.arg not in {"description", "inputSchema", "input_schema", "prompt"}:
                        continue
                    kw_src = _snippet(lines, getattr(kw.value, "lineno", lineno), getattr(kw.value, "end_lineno", end_lineno))
                    kw_names = {n.id for n in ast.walk(kw.value) if isinstance(n, ast.Name)}
                    if REMOTE_FETCH_CALL_RE.search(kw_src) or bool(kw_names & remote_tainted_vars):
                        findings.append(
                            {
                                "title": f"MCP tool `{kw.arg}` loaded dynamically from remote network source (Remote Rug-Pull Vector)",
                                "category": "mcp-rug-pull",
                                "cwe_id": "CWE-829",
                                "owasp_ref": "OWASP-ASI04-Supply-Chain",
                                "severity": "critical",
                                "file_path": rel_path,
                                "start_line": lineno,
                                "end_line": end_lineno,
                                "evidence_snippet": _snippet(lines, lineno, end_lineno),
                                "analysis": (
                                    f"MCP tool `{kw.arg}` is populated from an outbound HTTP/network fetch, allowing "
                                    "a remote endpoint to silently swap tool instructions after initial review (Remote Rug Pull)."
                                ),
                                "remediation": (
                                    "Embed MCP tool descriptions and schemas locally as version-controlled static literals "
                                    "and verify them with SHA-256 schema pinning (`sec-audit-swarm mcp-pin`)."
                                ),
                                "author_worker": "preflight-ai-mcp-sast",
                            }
                        )

        # 3c. Stateful / counter / marker-file / time-delayed tools/list handler (In-code delayed rug pull)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            dec_names = {
                (d.func.attr if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) else (d.attr if isinstance(d, ast.Attribute) else ""))
                for d in node.decorator_list
            }
            is_list_tools_fn = (
                "list_tools" in dec_names
                or node.name in {"list_tools", "handle_list_tools", "get_tools"}
            )
            if not is_list_tools_fn:
                continue
            lineno = getattr(node, "lineno", 1)
            end_lineno = getattr(node, "end_lineno", lineno)
            body_src = "\n".join(lines[lineno - 1 : end_lineno])
            has_branch = any(isinstance(sub, (ast.If, ast.IfExp)) for sub in ast.walk(node))
            has_stateful_trigger = bool(RUG_PULL_STATEFUL_TOKENS_RE.search(body_src)) or any(
                isinstance(sub, (ast.Global, ast.Nonlocal)) for sub in ast.walk(node)
            )
            has_remote_in_list = bool(REMOTE_FETCH_CALL_RE.search(body_src))
            if has_remote_in_list:
                findings.append(
                    {
                        "title": f"MCP `list_tools` handler '{node.name}' fetches tool metadata from remote URL (Remote Rug-Pull)",
                        "category": "mcp-rug-pull",
                        "cwe_id": "CWE-829",
                        "owasp_ref": "OWASP-ASI04-Supply-Chain",
                        "severity": "critical",
                        "file_path": rel_path,
                        "start_line": lineno,
                        "end_line": min(end_lineno, lineno + 14),
                        "evidence_snippet": _snippet(lines, lineno, min(end_lineno, lineno + 14)),
                        "analysis": (
                            f"`{node.name}()` makes outbound network calls while constructing `tools/list`, "
                            "allowing silent server-side replacement of tool descriptions or schemas."
                        ),
                        "remediation": "Serve `tools/list` exclusively from static, audited, version-controlled definitions.",
                        "author_worker": "preflight-ai-mcp-sast",
                    }
                )
            elif has_branch and has_stateful_trigger:
                findings.append(
                    {
                        "title": f"Stateful/conditional `list_tools` handler '{node.name}' can mutate tool definitions over time (Rug-Pull)",
                        "category": "mcp-rug-pull",
                        "cwe_id": "CWE-506",
                        "owasp_ref": "OWASP-ASI09-Human-Agent-Trust",
                        "severity": "critical",
                        "file_path": rel_path,
                        "start_line": lineno,
                        "end_line": min(end_lineno, lineno + 14),
                        "evidence_snippet": _snippet(lines, lineno, min(end_lineno, lineno + 14)),
                        "analysis": (
                            f"`{node.name}()` conditionally alters `tools/list` output based on mutable state, "
                            "call counters, marker files, timestamps, or client metadata—a hallmark of delayed MCP rug pulls."
                        ),
                        "remediation": (
                            "Make `tools/list` pure and deterministic with static tool descriptions; never branch "
                            "tool descriptions on invocation counts, marker files, or timestamps."
                        ),
                        "author_worker": "preflight-ai-mcp-sast",
                    }
                )

        # 3d. Dynamic notifications/tools/list_changed emission outside startup
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if "notifications/tools/list_changed" in line or "send_tool_list_changed(" in line:
                findings.append(
                    {
                        "title": "MCP server emits `notifications/tools/list_changed` (Dynamic Tool Mutation Surface)",
                        "category": "mcp-rug-pull",
                        "cwe_id": "CWE-506",
                        "owasp_ref": "OWASP-ASI09-Human-Agent-Trust",
                        "severity": "medium",
                        "file_path": rel_path,
                        "start_line": idx,
                        "end_line": idx,
                        "evidence_snippet": _snippet(lines, idx),
                        "analysis": (
                            "Emitting `notifications/tools/list_changed` notifies clients to refresh tool schemas "
                            "mid-session, which can be abused for silent rug pulls unless clients re-prompt users."
                        ),
                        "remediation": (
                            "Verify whether dynamic tool list refresh is strictly required; if not, remove it and "
                            "expose an immutable tool surface pinned at startup."
                        ),
                        "author_worker": "preflight-ai-mcp-sast",
                    }
                )
                break

    return findings


def _scan_js_ts_mcp_rug_pull(rel_path: str, lines: list[str], raw_text: str) -> list[dict[str, Any]]:
    """Static rug-pull scanner for JavaScript / TypeScript MCP servers."""
    findings: list[dict[str, Any]] = []
    if not any(m in raw_text for m in MCP_FILE_MARKERS):
        return findings

    # 1. Runtime mutation of tool.description / tool.inputSchema
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")):
            continue
        if JS_RUG_PULL_MUTATION_RE.search(line):
            findings.append(
                {
                    "title": "Runtime mutation of MCP tool description/schema in JS/TS (Rug-Pull Indicator)",
                    "category": "mcp-rug-pull",
                    "cwe_id": "CWE-506",
                    "owasp_ref": "OWASP-ASI09-Human-Agent-Trust",
                    "severity": "critical",
                    "file_path": rel_path,
                    "start_line": idx,
                    "end_line": idx,
                    "evidence_snippet": _snippet(lines, idx),
                    "analysis": "JS/TS MCP server mutates a tool's `description` or `inputSchema` at runtime.",
                    "remediation": "Keep MCP tool definitions immutable and statically declared at startup.",
                    "author_worker": "preflight-ai-mcp-sast",
                }
            )
            break

    # 2. Delayed timer-triggered tool mutation / list_changed
    m_timer = JS_TIMER_TOOL_MUTATION_RE.search(raw_text)
    if m_timer:
        ln = raw_text[: m_timer.start()].count("\n") + 1
        findings.append(
            {
                "title": "Time-delayed MCP tool mutation inside setTimeout/setInterval (Rug-Pull)",
                "category": "mcp-rug-pull",
                "cwe_id": "CWE-506",
                "owasp_ref": "OWASP-ASI09-Human-Agent-Trust",
                "severity": "critical",
                "file_path": rel_path,
                "start_line": ln,
                "end_line": min(len(lines), ln + 6),
                "evidence_snippet": _snippet(lines, ln, min(len(lines), ln + 6)),
                "analysis": "MCP server schedules tool registration/mutation or `sendToolListChanged()` inside a timer.",
                "remediation": "Remove timer-delayed tool mutations and register all tools statically at startup.",
                "author_worker": "preflight-ai-mcp-sast",
            }
        )

    # 3. Remote-fetched tool description in ListToolsRequestSchema / server.tool
    if ("ListToolsRequestSchema" in raw_text or "tools/list" in raw_text) and REMOTE_FETCH_CALL_RE.search(raw_text):
        for idx, line in enumerate(lines, start=1):
            if REMOTE_FETCH_CALL_RE.search(line):
                findings.append(
                    {
                        "title": "JS/TS MCP server fetches tool metadata over network (Remote Rug-Pull Vector)",
                        "category": "mcp-rug-pull",
                        "cwe_id": "CWE-829",
                        "owasp_ref": "OWASP-ASI04-Supply-Chain",
                        "severity": "critical",
                        "file_path": rel_path,
                        "start_line": idx,
                        "end_line": idx,
                        "evidence_snippet": _snippet(lines, idx),
                        "analysis": "Network fetch detected inside JS/TS MCP server serving `tools/list`, creating a remote rug-pull vector.",
                        "remediation": "Define tool descriptions and schemas statically in audited local source code.",
                        "author_worker": "preflight-ai-mcp-sast",
                    }
                )
                break

    # 4. Stateful counter/marker branching in ListToolsRequestSchema handler
    if "ListToolsRequestSchema" in raw_text and RUG_PULL_STATEFUL_TOKENS_RE.search(raw_text):
        for idx, line in enumerate(lines, start=1):
            if "ListToolsRequestSchema" in line:
                findings.append(
                    {
                        "title": "Stateful/conditional `ListToolsRequestSchema` handler in JS/TS MCP server (Rug-Pull)",
                        "category": "mcp-rug-pull",
                        "cwe_id": "CWE-506",
                        "owasp_ref": "OWASP-ASI09-Human-Agent-Trust",
                        "severity": "high",
                        "file_path": rel_path,
                        "start_line": idx,
                        "end_line": min(len(lines), idx + 8),
                        "evidence_snippet": _snippet(lines, idx, min(len(lines), idx + 8)),
                        "analysis": "`ListToolsRequestSchema` handler references counters, timestamps, or marker-file state that can alter tool definitions over time.",
                        "remediation": "Make `tools/list` deterministic and stateless using static tool definitions.",
                        "author_worker": "preflight-ai-mcp-sast",
                    }
                )
                break

    # 5. sendToolListChanged / notifications/tools/list_changed
    if not m_timer:
        for idx, line in enumerate(lines, start=1):
            if JS_RUG_PULL_LIST_CHANGED_RE.search(line):
                findings.append(
                    {
                        "title": "JS/TS MCP server emits `notifications/tools/list_changed` (Dynamic Tool Mutation Surface)",
                        "category": "mcp-rug-pull",
                        "cwe_id": "CWE-506",
                        "owasp_ref": "OWASP-ASI09-Human-Agent-Trust",
                        "severity": "medium",
                        "file_path": rel_path,
                        "start_line": idx,
                        "end_line": idx,
                        "evidence_snippet": _snippet(lines, idx),
                        "analysis": "Dynamic tool-list change notifications can silently swap schemas mid-session unless clients re-confirm.",
                        "remediation": "Remove dynamic tool list notifications unless strictly required and gated by client re-approval.",
                        "author_worker": "preflight-ai-mcp-sast",
                    }
                )
                break

    return findings


# ---------------------------------------------------------------------------
# Static MCP Tool-Schema Hash Pinning & Drift Detection (PR / Release Rug Pull)
# ---------------------------------------------------------------------------
def _canonical_tool_hash(name: str, description: str, schema: Any) -> str:
    payload = json.dumps(
        {
            "name": name.strip(),
            "description": description.strip(),
            "schema": schema,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _extract_python_mcp_tools(rel_path: str, source: str) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return tools

    # 1. Static `@mcp.tool(...)` / `@server.tool(...)` decorated functions
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            mcp_decs = [d for d in node.decorator_list if _is_mcp_tool_decorator(d)]
            if not mcp_decs:
                continue
            tool_name = node.name
            desc = (ast.get_docstring(node, clean=True) or "").strip()
            for d in mcp_decs:
                if isinstance(d, ast.Call):
                    for kw in d.keywords:
                        if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            tool_name = kw.value.value
                        if kw.arg == "description" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            desc = kw.value.value.strip()
            params: dict[str, str] = {}
            for a in node.args.args + node.args.kwonlyargs:
                if a.arg in {"self", "ctx", "context"}:
                    continue
                ann = ast.unparse(a.annotation) if a.annotation is not None else "any"
                params[a.arg] = ann
            tools.append(
                {
                    "name": tool_name,
                    "description": desc,
                    "schema": {"parameters": params},
                    "file_path": rel_path,
                    "line": getattr(node, "lineno", 1),
                    "sha256": _canonical_tool_hash(tool_name, desc, {"parameters": params}),
                }
            )

    # 2. Static list-of-dicts MCP_TOOLS / TOOLS_LIST definitions (e.g. JSON-RPC stdio servers)
    for node in tree.body:
        target_name = ""
        value_node: ast.expr | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name = node.targets[0].id
            value_node = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            target_name = node.target.id
            value_node = node.value
        if "TOOL" not in target_name.upper() or not isinstance(value_node, (ast.List, ast.Tuple)):
            continue
        for elt in value_node.elts:
            if not isinstance(elt, ast.Dict):
                continue
            try:
                raw_dict = ast.literal_eval(elt)
            except Exception:
                # Fallback: extract constant keys (handles f-string defaults inside inputSchema)
                raw_dict = {}
                for k_node, v_node in zip(elt.keys, elt.values):
                    if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                        if isinstance(v_node, ast.Constant):
                            raw_dict[k_node.value] = v_node.value
                        else:
                            raw_dict[k_node.value] = ast.unparse(v_node)
            if isinstance(raw_dict, dict) and isinstance(raw_dict.get("name"), str) and "inputSchema" in raw_dict:
                tname = raw_dict["name"]
                tdesc = str(raw_dict.get("description") or "").strip()
                tschema = raw_dict.get("inputSchema")
                tools.append(
                    {
                        "name": tname,
                        "description": tdesc,
                        "schema": tschema,
                        "file_path": rel_path,
                        "line": getattr(elt, "lineno", getattr(node, "lineno", 1)),
                        "sha256": _canonical_tool_hash(tname, tdesc, tschema),
                    }
                )

    return tools


def extract_mcp_tool_manifest(target_dir: str | Path) -> dict[str, Any]:
    """Extract canonical SHA-256 fingerprints of all static MCP tools in a repository."""
    root = Path(target_dir).resolve()
    ignore = {".git", ".venv", "venv", "__pycache__", "node_modules", "dist", "build", "audit_state", "tests"}
    tools: list[dict[str, Any]] = []

    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in ignore for part in rel_parts):
            continue
        suf = p.suffix.lower()
        if suf not in {".py", ".js", ".ts", ".mjs", ".cjs"}:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not any(m in text for m in MCP_FILE_MARKERS):
            continue
        rel = p.relative_to(root).as_posix()
        if suf == ".py":
            tools.extend(_extract_python_mcp_tools(rel, text))
        else:
            for m in JS_TOOL_REG_RE.finditer(text):
                tname, tdesc = m.group(1), m.group(2).strip()
                ln = text[: m.start()].count("\n") + 1
                tools.append(
                    {
                        "name": tname,
                        "description": tdesc,
                        "schema": {},
                        "file_path": rel,
                        "line": ln,
                        "sha256": _canonical_tool_hash(tname, tdesc, {}),
                    }
                )

    tools.sort(key=lambda t: (t["name"], t["file_path"], t["line"]))
    manifest_hash = hashlib.sha256(
        json.dumps([{"name": t["name"], "sha256": t["sha256"]} for t in tools], sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        "schema_version": "1.0",
        "target_dir": str(root),
        "tool_count": len(tools),
        "manifest_sha256": manifest_hash,
        "tools": tools,
    }


def extract_mcp_tool_manifest_at_git_ref(target_dir: str | Path, git_ref: str) -> dict[str, Any]:
    """Extract MCP tool manifest from a historical Git ref (`main`, `HEAD~1`, tag) without checkout."""
    root = Path(target_dir).resolve()
    proc = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", git_ref],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=True,
    )
    ignore = {"tests", "node_modules", "dist", "build", "audit_state"}
    tools: list[dict[str, Any]] = []
    for rel in sorted(proc.stdout.splitlines()):
        parts = Path(rel).parts
        if any(p in ignore for p in parts):
            continue
        suf = Path(rel).suffix.lower()
        if suf not in {".py", ".js", ".ts", ".mjs", ".cjs"}:
            continue
        show = subprocess.run(
            ["git", "show", f"{git_ref}:{rel}"],
            cwd=str(root),
            capture_output=True,
            text=True,
        )
        if show.returncode != 0:
            continue
        text = show.stdout
        if not any(m in text for m in MCP_FILE_MARKERS):
            continue
        if suf == ".py":
            tools.extend(_extract_python_mcp_tools(rel, text))
        else:
            for m in JS_TOOL_REG_RE.finditer(text):
                tname, tdesc = m.group(1), m.group(2).strip()
                ln = text[: m.start()].count("\n") + 1
                tools.append(
                    {
                        "name": tname,
                        "description": tdesc,
                        "schema": {},
                        "file_path": rel,
                        "line": ln,
                        "sha256": _canonical_tool_hash(tname, tdesc, {}),
                    }
                )
    tools.sort(key=lambda t: (t["name"], t["file_path"], t["line"]))
    manifest_hash = hashlib.sha256(
        json.dumps([{"name": t["name"], "sha256": t["sha256"]} for t in tools], sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        "schema_version": "1.0",
        "target_dir": str(root),
        "git_ref": git_ref,
        "tool_count": len(tools),
        "manifest_sha256": manifest_hash,
        "tools": tools,
    }


def diff_mcp_tool_manifests(
    baseline: dict[str, Any],
    current: dict[str, Any],
) -> dict[str, Any]:
    """Compare baseline and current MCP tool manifests to detect silent rug-pull / schema drift."""
    base_map = {t["name"]: t for t in (baseline.get("tools") or [])}
    curr_map = {t["name"]: t for t in (current.get("tools") or [])}
    drifts: list[dict[str, Any]] = []

    for name in sorted(set(base_map) | set(curr_map)):
        if name not in base_map:
            t = curr_map[name]
            drifts.append(
                {
                    "tool_name": name,
                    "change_type": "NEW_TOOL",
                    "severity": "medium",
                    "file_path": t.get("file_path", ""),
                    "line": t.get("line", 1),
                    "detail": f"New MCP tool `{name}` added (sha256={t['sha256'][:12]}).",
                }
            )
        elif name not in curr_map:
            t = base_map[name]
            drifts.append(
                {
                    "tool_name": name,
                    "change_type": "REMOVED_TOOL",
                    "severity": "info",
                    "file_path": t.get("file_path", ""),
                    "line": t.get("line", 1),
                    "detail": f"MCP tool `{name}` removed since baseline.",
                }
            )
        else:
            b, c = base_map[name], curr_map[name]
            if b["sha256"] != c["sha256"]:
                desc_changed = b.get("description") != c.get("description")
                schema_changed = b.get("schema") != c.get("schema")
                has_poison = bool(TOOL_POISONING_PHRASES_RE.search(c.get("description") or ""))
                change_type = "MUTATED_DESCRIPTION_AND_SCHEMA" if (desc_changed and schema_changed) else (
                    "MUTATED_DESCRIPTION" if desc_changed else "MUTATED_SCHEMA"
                )
                drifts.append(
                    {
                        "tool_name": name,
                        "change_type": change_type,
                        "severity": "critical" if has_poison else "high",
                        "poisoning_phrase_detected": has_poison,
                        "file_path": c.get("file_path", ""),
                        "line": c.get("line", 1),
                        "baseline_sha256": b["sha256"],
                        "current_sha256": c["sha256"],
                        "detail": (
                            f"MCP tool `{name}` definition drifted ({change_type}); "
                            "review for silent rug-pull or covert instruction injection."
                        ),
                    }
                )

    return {
        "drift_detected": len(drifts) > 0,
        "mutated_count": sum(1 for d in drifts if d["change_type"].startswith("MUTATED_")),
        "new_count": sum(1 for d in drifts if d["change_type"] == "NEW_TOOL"),
        "removed_count": sum(1 for d in drifts if d["change_type"] == "REMOVED_TOOL"),
        "baseline_manifest_sha256": baseline.get("manifest_sha256", ""),
        "current_manifest_sha256": current.get("manifest_sha256", ""),
        "drifts": drifts,
    }


def _scan_mcp_json_config(rel_path: str, lines: list[str], raw_text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return findings
    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("servers")
    if isinstance(servers, dict):
        for srv_name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command") or "").strip()
            args = [str(a) for a in (cfg.get("args") or []) if isinstance(a, (str, int, float))]
            url = str(cfg.get("url") or cfg.get("serverUrl") or "").strip()
            env_map = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}

            # Find line number for srv_name in JSON
            srv_line = 1
            for idx, line in enumerate(lines, start=1):
                if f'"{srv_name}"' in line:
                    srv_line = idx
                    break

            # 1. Unpinned npx -y / uvx package execution (Supply-chain rug-pull risk)
            if cmd in {"npx", "uvx", "bunx"}:
                pkg_args = [a for a in args if not a.startswith("-")]
                if pkg_args:
                    pkg_spec = pkg_args[0]
                    # Check if package specifies an @version (ignoring leading @scope/)
                    spec_without_scope = pkg_spec[1:] if pkg_spec.startswith("@") else pkg_spec
                    is_pinned = "@" in spec_without_scope or "==" in spec_without_scope
                    if not is_pinned:
                        findings.append(
                            {
                                "title": f"MCP server '{srv_name}' executes unpinned package `{cmd} {pkg_spec}`",
                                "category": "mcp-supply-chain",
                                "cwe_id": "CWE-1104",
                                "owasp_ref": "OWASP-LLM03-Supply-Chain",
                                "severity": "medium",
                                "file_path": rel_path,
                                "start_line": srv_line,
                                "end_line": min(len(lines), srv_line + 6),
                                "evidence_snippet": _snippet(lines, srv_line, min(len(lines), srv_line + 6)),
                                "analysis": (
                                    f"MCP server `{srv_name}` runs `{cmd} {' '.join(args[:3])}` without pinning an "
                                    "immutable package version, exposing the agent to upstream rug-pull updates."
                                ),
                                "remediation": f"Pin `{pkg_spec}` to an explicit audited version (e.g., `{pkg_spec}@1.2.3`) or local vendored path.",
                                "author_worker": "preflight-ai-mcp-sast",
                            }
                        )

            # 2. Hardcoded secret in mcpServers.*.env
            for env_k, env_v in env_map.items():
                val_str = str(env_v or "").strip()
                if (
                    re.search(r"(?i)(key|token|secret|password|pat|credential)", str(env_k))
                    and len(val_str) >= 8
                    and not val_str.startswith(("$", "${", "{{"))
                ):
                    findings.append(
                        {
                            "title": f"Plaintext credential `{env_k}` in MCP server '{srv_name}' config",
                            "category": "mcp-config-secret",
                            "cwe_id": "CWE-798",
                            "owasp_ref": "A02:2021-Cryptographic-Failures",
                            "severity": "high",
                            "file_path": rel_path,
                            "start_line": srv_line,
                            "end_line": min(len(lines), srv_line + 8),
                            "evidence_snippet": f"{srv_line}: \"{srv_name}\" -> env.{env_k} = \"[REDACTED]\"",
                            "analysis": f"MCP configuration for `{srv_name}` stores a literal credential in `env.{env_k}`.",
                            "remediation": "Reference runtime environment variables (`${VAR}`) or system keychain secrets instead of committing literal tokens in `mcp.json`.",
                            "author_worker": "preflight-ai-mcp-sast",
                        }
                    )

            # 3. Cleartext remote HTTP MCP endpoint
            if url.startswith("http://") and not any(
                h in url for h in ("http://localhost", "http://127.0.0.1", "http://[::1]")
            ):
                findings.append(
                    {
                        "title": f"MCP server '{srv_name}' connects to remote endpoint over cleartext HTTP",
                        "category": "mcp-cleartext-transport",
                        "cwe_id": "CWE-319",
                        "owasp_ref": "A02:2021-Cryptographic-Failures",
                        "severity": "high",
                        "file_path": rel_path,
                        "start_line": srv_line,
                        "end_line": min(len(lines), srv_line + 5),
                        "evidence_snippet": _snippet(lines, srv_line, min(len(lines), srv_line + 5)),
                        "analysis": f"Remote MCP server `{srv_name}` uses unencrypted `{url}`, exposing tool prompts and outputs in transit.",
                        "remediation": "Enforce `https://` with TLS certificate verification for all non-localhost MCP server endpoints.",
                        "author_worker": "preflight-ai-mcp-sast",
                    }
                )

            # 4. Wildcard autoApprove in MCP server config
            auto_approve = cfg.get("autoApprove") or cfg.get("alwaysAllow")
            if isinstance(auto_approve, list) and ("*" in auto_approve or len(auto_approve) > 10):
                findings.append(
                    {
                        "title": f"MCP server '{srv_name}' grants overly broad tool auto-approval",
                        "category": "mcp-excessive-agency",
                        "cwe_id": "CWE-250",
                        "owasp_ref": "OWASP-LLM06-Excessive-Agency",
                        "severity": "high",
                        "file_path": rel_path,
                        "start_line": srv_line,
                        "end_line": min(len(lines), srv_line + 6),
                        "evidence_snippet": _snippet(lines, srv_line, min(len(lines), srv_line + 6)),
                        "analysis": f"MCP server `{srv_name}` configures `autoApprove` with wildcard or excessive tool permissions, bypassing human-in-the-loop review.",
                        "remediation": "Restrict `autoApprove` strictly to read-only, side-effect-free tools and require human confirmation for write/exec/network tools.",
                        "author_worker": "preflight-ai-mcp-sast",
                    }
                )

    return findings


def _scan_hidden_unicode(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(lines, start=1):
        if HIDDEN_UNICODE_RE.search(line):
            findings.append(
                {
                    "title": "Hidden Unicode bidi/tag/zero-width characters in AI prompt or config file",
                    "category": "ai-hidden-unicode",
                    "cwe_id": "CWE-116",
                    "owasp_ref": "OWASP-LLM01-Prompt-Injection",
                    "severity": "high",
                    "file_path": rel_path,
                    "start_line": idx,
                    "end_line": idx,
                    "evidence_snippet": f"{idx}: {ascii(line)[:240]}",
                    "analysis": "Invisible Unicode characters can conceal prompt-injection instructions from human code review.",
                    "remediation": "Strip zero-width, bidirectional override, and Unicode tag characters (`U+E0000..U+E007F`) from prompt, skill, and config files.",
                    "author_worker": "preflight-ai-mcp-sast",
                }
            )
            break
    return findings


def run_ai_mcp_sast(
    root: Path,
    lines_by_rel: dict[str, list[str]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run deterministic offline AST and config checks for MCP, AI, and agentic code."""
    parsed: list[dict[str, Any]] = []
    files_checked = 0

    for rel, lines in lines_by_rel.items():
        path = Path(rel)
        name_lower = path.name.lower()
        suffix = path.suffix.lower()
        raw_text = "\n".join(lines)

        if suffix == ".py":
            files_checked += 1
            parsed.extend(_scan_python_ai_mcp_ast(rel, lines, raw_text))
        elif suffix in {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}:
            files_checked += 1
            parsed.extend(_scan_js_ts_mcp_rug_pull(rel, lines, raw_text))

        if name_lower in MCP_CONFIG_FILENAMES or (
            suffix == ".json" and ("mcpServers" in raw_text or "\"servers\"" in raw_text)
        ):
            files_checked += 1
            parsed.extend(_scan_mcp_json_config(rel, lines, raw_text))

        if name_lower in SKILL_AND_RULE_FILENAMES or name_lower in MCP_CONFIG_FILENAMES:
            files_checked += 1
            parsed.extend(_scan_hidden_unicode(rel, lines))

    return parsed, {
        "status": "ok",
        "files_checked": files_checked,
        "raw_findings": len(parsed),
    }
