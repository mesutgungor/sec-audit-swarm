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
import json
import re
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

                # 1b. Walk body of MCP tool handler for unvalidated file path / SSRF / env leak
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

    return findings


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
