---
name: defensive-audit-swarm
description: >-
  Orchestrates a multi-agent defensive source-code security audit, container/config
  hardening review, independent static verification, and SARIF/Semgrep reporting
  against a local repository using Antigravity Swarm or `run_workflow`. Use when
  the user asks to audit, harden, or review a local codebase for security weaknesses.
---

# Defensive Source-Code Audit & Hardening Swarm

This skill runs a Coordinator-Worker defensive security audit backed by a shared
SQLite blackboard (`sec_audit`), deterministic static preflight checks, parallel
specialist auditors, independent static verification, and SARIF 2.1.0 + Semgrep
rule export.

See [references/owasp_checklist.md](./references/owasp_checklist.md) for the
domain rubrics and static verification rejection criteria.

## Prerequisites & Blackboard Commands

Always run commands from the repository / workspace root:

```bash
# 1. Initialize run, seed Coverage Ledger & run deterministic static preflight
#    (pass --resume-from <PREV_RUN_ID> for additive/resumable multi-run audits)
python3 -m sec_audit init <TARGET_DIR> --db audit_state/blackboard.db

# 2. Inspect compact run summary, assets, and Coverage Ledger units
python3 -m sec_audit status --db audit_state/blackboard.db
python3 -m sec_audit list-assets --db audit_state/blackboard.db
python3 -m sec_audit coverage list --db audit_state/blackboard.db

# 3. Group files into token-bounded semantic audit bundles by security domain
python3 -m sec_audit group-files <TARGET_DIR> --max-tokens 12000 --max-files 12

# 4. Debug exactly which scanners, Semgrep rules, custom `.sec-audit-rules.json` rules & ignores apply to a file
python3 -m sec_audit rules-check <TARGET_DIR> <RELATIVE_FILE_PATH>

# 5. Deterministically validate findings, disk line bounds, SoD, and Coverage Ledger integrity
python3 -m sec_audit validate-run --db audit_state/blackboard.db

# 6. Export verified report, NEEDS-VALIDATION.md, SARIF 2.1.0, findings.json, coverage-ledger.json,
#    Semgrep rules, Threat Model/Compliance Matrix, and CycloneDX SBOM
python3 -m sec_audit export --db audit_state/blackboard.db --out audit_state

# 7. Export diff-hunk-anchored GitHub PR Review JSON, GitLab MR Discussions JSON & PR Markdown
python3 -m sec_audit pr-review --db audit_state/blackboard.db --base-ref main --out audit_state

# 8. Expose `sec_audit` as a stdio MCP Server for external MCP-compatible IDEs/agents
python3 -m sec_audit mcp-server --db audit_state/blackboard.db
```

---

## Mode 1: Native Interactive Antigravity Swarm (`swarm` tool)

Use Mode 1 when you want interactive collaboration on the shared Swarm board,
optional live human-in-the-loop review, or parallel defensive patch authoring.

### Step 1 — Preflight & Planning (Coordinator)
1. Run `python3 -m sec_audit init <TARGET_DIR> --db audit_state/blackboard.db`.
2. Inspect `status` and `list-assets` so you know the exact files, routes, and
   preflight candidate IDs before spawning workers.

### Step 2 — Fan Out Sharded Specialist Auditors (Read-Only)
Spawn four read-only specialists in parallel using `swarm(action="add", workspace="inherit", ...)`:
- **`name: "auditor"`** with **`tasks`**:
  1. `"auth-access: Audit authentication, session/JWT handling, and authorization boundaries in <TARGET_DIR>"`
  2. `"input-dataflow: Trace untrusted inputs to SQL, shell, template, file path, and outbound HTTP sinks in <TARGET_DIR>"`
  3. `"crypto-secrets: Audit secrets, password hashing, randomness, TLS/cookie flags, and sensitive logging in <TARGET_DIR>"`
  4. `"container-config: Audit Dockerfiles, Compose files, CORS/headers, debug modes, and dependency hygiene in <TARGET_DIR>"`

Each worker brief MUST instruct the worker to:
- Read its modular domain playbook under [references/](./references/) (`web_auth.md`, `dataflow_injection.md`, `crypto_secrets.md`, `cloud_iac_cicd.md`, or `ai_llm_mcp.md`).
- Inspect its assigned `coverage_ledger` units in `<TARGET_DIR>` directly and mark each unit `audited` or `not_applicable` via `python3 -m sec_audit coverage update <UNIT_ID> --status audited --owner <worker-name>`.
- Submit every concrete static weakness (classified as `--kind vulnerability` or `--kind hardening_note`) via:
  ```bash
  python3 -m sec_audit add-finding --db audit_state/blackboard.db \
    --title "..." --category "..." --cwe "CWE-XXX" --owasp "..." \
    --severity high --kind vulnerability --file "relative/path.py" --start-line 10 --end-line 14 \
    --snippet "..." --analysis "..." --remediation "..." --author "<worker-name>"
  ```
- Post only a compact list of submitted `F-XXX` IDs back to the Coordinator.

### Step 3 — Independent Adversarial Static Verification (`static-verifier`)
Once all auditors finish, spawn **`static-verifier`** (`workspace: "inherit"`):
- Reads [references/verifier_falsification.md](./references/verifier_falsification.md).
- Runs `python3 -m sec_audit list-findings --db audit_state/blackboard.db --status candidate`.
- Attempts to **disprove** every candidate against full file & caller context before deciding:
  - `verified` (with `--kind vulnerability` or `--kind hardening_note`)
  - `needs_validation` (with `--unresolved-question "..."`; severity automatically becomes `unassigned` and non-blocking)
  - `rejected`
- Records each verdict via:
  ```bash
  python3 -m sec_audit verify-finding <F-XXX> --db audit_state/blackboard.db \
    --verdict verified|needs_validation|rejected --verifier static-verifier \
    --kind vulnerability|hardening_note --rationale "..." \
    [--preconditions "..."] [--mitigated-paths "..."] [--existing-test-refs "..."] \
    [--verification-tier static_verified|runtime_reproduced]
  ```
- For `critical`/`high` vulnerabilities, optionally confirm with a non-destructive in-process unit test in an isolated worktree and upgrade `--verification-tier runtime_reproduced`.
- Note: The blackboard mechanically enforces `verifier != author`.

### Step 4 — Export & Optional Hardening Patches
1. Coordinator runs `python3 -m sec_audit export --db audit_state/blackboard.db --out audit_state`.
2. If the user approves applying defensive fixes, spawn **`hardening-patcher`**
   with `workspace: "share"` to implement remediation patches and defensive unit
   tests for the `verified` findings only, then re-verify with tests and preflight.
3. Kill finished workers cleanly via `swarm(action="kill", ...)` after landing work.

---

## Mode 2: Deterministic Pipeline (`run_workflow`)

Use Mode 2 for repeatable, one-command phased execution returning strict JSON:

```text
run_workflow(
  ScriptPath="<WORKSPACE_ROOT>/workflows/defensive_audit_workflow.py",
  Args={"target_dir": "<TARGET_DIR>", "output_dir": "audit_state"},
  Description="Run defensive multi-agent source-code audit swarm"
)
```

## Validation Checklist
- `audit_state/blackboard.db` has `0` unreviewed `candidate` findings remaining.
- Every `verified` finding has `verifier_worker != author_worker` and valid `file:line`.
- `audit_state/report.md`, `audit_state/report.sarif` (SARIF 2.1.0), and
  `audit_state/custom_semgrep_rules.yml` are generated and non-empty when verified
  findings exist.
