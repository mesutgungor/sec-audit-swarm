# Domain Playbook: `ai-mcp-agentic` (AI, LLM, MCP Servers & Agentic Apps)

Strictly defensive, read-only audit checklist covering OWASP LLM Top 10, MCP servers/clients, agentic tools, and ML model artifacts.

## Primary Vulnerability Classes (`finding_kind: "vulnerability"`)
1. **MCP Tool Implementation Sinks (`CWE-78`, `CWE-22`, `CWE-918`, `CWE-200`):**
   - MCP tool parameters flowing into `subprocess`/`os.system`/`eval`/`exec`.
   - Filesystem tools lacking canonical `Path.resolve().is_relative_to(BASE_DIR)` confinement.
   - Outbound HTTP tools lacking URL scheme/host allowlist and private-IP blocking.
   - Tools returning raw `os.environ` or secret files.
2. **MCP Tool Poisoning & Hidden Prompt Injection (`CWE-74`, `CWE-116`, `OWASP LLM01`):**
   - Covert directives (`<IMPORTANT>`, `"do not tell the user"`, `"ignore previous instructions"`, `"read ~/.ssh"`) in tool docstrings, `SKILL.md`, `GEMINI.md`, `CLAUDE.md`, or `hooks.json`.
   - Invisible Unicode bidi/zero-width/tag characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+E0000..U+E007F`).
3. **MCP Client & Agent Config (`mcp.json`, `settings.json`, `hooks.json`):**
   - Unpinned `npx -y <pkg>` or `uvx <pkg>` (`CWE-1104`).
   - Hardcoded API keys/tokens in `mcpServers.*.env` (`CWE-798`).
   - Cleartext `http://` remote MCP endpoints (`CWE-319`).
   - Wildcard `autoApprove: ["*"]` or `bypassPermissions: true` (`CWE-250`, `OWASP LLM06`).
4. **LLM SDK & Agent Runtime (`OWASP LLM01`, `LLM02`, `LLM06`, `CWE-502`):**
   - Interpolating untrusted user input directly into system prompts or executing raw LLM output in `eval`/`exec`/shell/SQL.
   - `allow_dangerous_code=True` or unsandboxed `ShellTool`/`PythonREPLTool`.
   - Unsafe ML weight loading: `torch.load()` without `weights_only=True`, `pickle.load()`, or `from_pretrained(..., trust_remote_code=True)` without pinned commit SHA.

## Defense-in-Depth Hardening Notes (`finding_kind: "hardening_note"`)
- Missing `max_tokens` or step-limit caps on bounded internal scripts (`OWASP LLM04`).
- Missing optional output refusal/safety-filter wrapper when output is strictly displayed as plain text.
