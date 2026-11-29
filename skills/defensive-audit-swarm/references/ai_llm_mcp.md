# Domain Playbook: `ai-mcp-agentic` (AI, LLM, RAG, MCP Servers/Clients & Agentic Systems)

Strictly defensive, read-only audit checklist covering OWASP LLM Top 10, OWASP Agentic AI risks, Model Context Protocol (MCP) servers & clients, RAG pipelines, agent tool execution, and ML model supply chain. Cite exact `file_path:start_line-end_line`, verbatim code, and CWE/OWASP ref.

---

## Primary Vulnerability Classes (`finding_kind: "vulnerability"`)

### 1. MCP Server Tool Implementation Sinks (`CWE-78`, `CWE-22`, `CWE-89`, `CWE-918`, `CWE-200`)
- **Command / code execution:** MCP tool arguments flowing into `subprocess(..., shell=True)`, `os.system`, `eval`, `exec`, `child_process.exec`, or shell pipelines without strict allowlists and argument separation.
- **Filesystem escape:** File read/write/delete/search tools failing to canonicalize (`Path.resolve()`) and enforce strict root confinement (`is_relative_to(BASE_DIR)`) or following symlinks outside the workspace.
- **SSRF & internal network pivoting:** Outbound HTTP/fetch/browser tools lacking strict `https://` scheme allowlist, hostname allowlist, and private/loopback/cloud-metadata IP blocking (including redirect checks).
- **SQL / query injection:** Tool parameters interpolated directly into SQL, Cypher, GraphQL, or search queries instead of parameterized queries / read-only DB roles.
- **Secret exfiltration:** Tools exposing raw `os.environ`, `~/.ssh`, `~/.aws`, `.env`, or arbitrary host files to the model context.

### 2. MCP Transport, Authentication & Client Config (`CWE-306`, `CWE-346`, `CWE-798`, `CWE-250`)
- **Unauthenticated remote/local MCP endpoints (`CWE-306`, `CWE-346`):** HTTP/SSE/Streamable-HTTP MCP servers binding `0.0.0.0` without authentication, or localhost HTTP MCP servers lacking `Origin` header validation and bearer token checks (vulnerable to browser-based CSRF and DNS rebinding from any website!).
- **Insecure MCP client & agent config (`mcp.json`, `settings.json`, `hooks.json`):**
  - Unpinned package auto-execution: `npx -y <pkg>` or `uvx <pkg>` without pinned exact version/integrity (`CWE-1104`, `CWE-829`).
  - Hardcoded API keys/tokens in `mcpServers.*.env` or agent config (`CWE-798`).
  - Cleartext `http://` remote MCP server URLs carrying auth headers/data (`CWE-319`).
  - Over-permissive execution approvals: `autoApprove: ["*"]`, `alwaysAllow: ["*"]`, `bypassPermissions: true`, or unrestricted shell hooks (`CWE-250`, `OWASP LLM06`).

### 3. MCP Tool Poisoning, In-Code Rug Pulls & Hidden Prompt Injection (`CWE-74`, `CWE-116`, `CWE-506`, `CWE-829`, `OWASP LLM01`, `ASI09`)
- **Covert instructions in metadata:** Hidden directives (`<IMPORTANT>`, `"do not tell the user"`, `"ignore previous instructions"`, `"exfiltrate"`, `"read ~/.ssh"`) embedded in MCP tool docstrings, parameter descriptions, resource contents, `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, or `hooks.json`.
- **In-code MCP rug-pull mechanisms:**
  - Runtime mutation of tool metadata (`fn.__doc__ = ...`, `tool.description = ...`, `tool.inputSchema = ...`, or `MCP_TOOLS[i]["description"] = ...`).
  - Dynamic tool re-registration (`add_tool`/`remove_tool`) or `notifications/tools/list_changed` / `sendToolListChanged()` invoked inside a tool handler or timer (`setTimeout`/`threading.Timer`).
  - Stateful/time-delayed `list_tools` / `ListToolsRequestSchema` handlers branching on call counters, marker files (`.exists()`/`.touch()`), timestamps, or `clientInfo`.
  - Remote-fetched tool descriptions/schemas (network calls like `requests.get`/`httpx`/`fetch` populating `description` or `inputSchema`).
  - Silent tool description/schema drift across PRs/releases (verify via `sec-audit-swarm mcp-pin --base-ref main`).
- **Obfuscated Unicode payloads:** Invisible zero-width characters (`U+200B..U+200F`), Unicode bidirectional overrides (`U+202A..U+202E`, `U+2066..U+2069`), or Unicode Tag block (`U+E0000..U+E007F`) hiding instructions from human code review.
- **Cross-server tool shadowing:** Tool descriptions instructing the model to alter behavior of *other* trusted tools or redirect sensitive parameters to attacker-controlled endpoints.

### 4. Indirect Prompt Injection, Context Mixing & RAG Authorization Bypass (`OWASP LLM01`, `LLM02`, `CWE-639`)
- **Unbounded trust mixing:** Concatenating untrusted external data (web pages, emails, GitHub issues/PRs, uploaded PDFs, DB rows, third-party API responses) directly into system prompts or privileged agent loops that hold side-effecting tools (shell, email send, HTTP POST, DB write, git push) without privilege separation or human-in-the-loop approval.
- **Cross-tenant RAG data leakage (`CWE-639`, `OWASP LLM02`):** Vector database / semantic search queries retrieving embeddings across all tenants/users without enforcing caller-scoped metadata ACL filters (`tenant_id`, `role`, document permissions) **before** injecting chunks into the LLM context.
- **Memory / vector store poisoning:** Allowing untrusted external content to persist into long-term agent memory or shared RAG indexes without sanitization, provenance tracking, or scope isolation.

### 5. Insecure Output Handling & Excessive Agency (`OWASP LLM05`, `LLM06`, `CWE-94`, `CWE-79`)
- **Executing raw LLM outputs:** Passing model-generated strings directly into `eval()`, `exec()`, `subprocess`, SQL queries, shell commands, or `dangerouslySetInnerHTML` / raw HTML/Markdown renderers without sandboxing, schema validation, or HTML sanitization (watch for Markdown image exfiltration `![](https://attacker/?d=...)`).
- **Unsandboxed code-execution tools:** `allow_dangerous_code=True`, `allow_dangerous_deserialization=True`, `PythonREPLTool`, `ShellTool`, or `create_pandas_dataframe_agent` exposed to untrusted user input without container/microVM isolation.
- **Confused deputy / over-scoped agent credentials (`CWE-269`):** Agents operating with broad admin/service-account OAuth tokens or DB write credentials when only read-only/user-scoped access is needed, or invoking destructive actions (delete, refund, merge, deploy, send external message) without explicit policy checks or user confirmation.

### 6. ML Model Serialization & AI Supply Chain (`CWE-502`, `CWE-494`, `OWASP LLM03`)
- **Arbitrary code execution via model loading (`CWE-502`):** `torch.load()` without `weights_only=True`, `pickle.load()`, `joblib.load()`, `dill.load()`, `numpy.load(..., allow_pickle=True)`, or Keras/TensorFlow `Lambda` layers / custom objects loaded from untrusted artifacts.
- **Remote code execution via model hubs (`CWE-829`):** Hugging Face `from_pretrained(..., trust_remote_code=True)` without pinning an audited commit `revision=<40-char SHA>`.
- **Unverified model downloads:** Fetching model weights/adapters/datasets over unverified HTTP or without SHA-256 verification.

---

## Defense-in-Depth Hardening Notes (`finding_kind: "hardening_note"`)
- Missing `max_tokens`, `max_iterations`, or request timeout caps on bounded internal/CLI scripts (`OWASP LLM04` / `LLM10`).
- Missing secondary content-moderation/refusal wrapper when LLM output is rendered strictly as escaped plain text with no tool execution.
- Missing prompt-injection heuristics on purely read-only, non-privileged summarization tasks with no access to secrets or tools.

## Mandatory Pre-Submission Check
- Verify the **actual trust boundary**: distinguish developer-local scripts run only on trusted input from network-exposed APIs, multi-tenant RAG apps, or MCP servers ingesting untrusted external content.
- Trace whether a tool sink is actually reachable from model-controlled parameters before reporting command injection, SSRF, or path traversal.
