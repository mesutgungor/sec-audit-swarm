# `sec-audit-swarm`

**An offline, multi-agent defensive source-code security audit swarm, Antigravity Plugin, stdio MCP Server, and Python CLI.**

`sec-audit-swarm` combines **10+ deterministic security engines** (SAST, IaC, SCA + call-graph reachability, Secrets, AI/MCP, CI/CD, OpenAPI, SBOM) with **coverage-led multi-agent auditing**, **disclosure-grade adversarial verification**, **diff-anchored PR reviews**, and **closed-loop worktree patch verification** — all strictly offline and read-only against your target repository.

---

## Architecture — How It Works

`sec-audit-swarm` separates **deterministic scanning & invariant enforcement** (code + SQLite constraints) from **semantic reasoning & adversarial falsification** (LLM specialists + independent verifiers):

```mermaid
flowchart TB
    subgraph INPUT["Target & Entrypoints (Read-Only)"]
        REPO["Target Repository
        (Source, IaC, CI/CD, Lockfiles)"]
        POLICY[".sec-audit-rules.json
        & .sec-audit-ignore"]
        ENTRY["Entrypoints
        CLI · Antigravity Plugin · Stdio MCP Server"]
    end

    subgraph P0["Phase 0 · Deterministic Preflight (Offline Code — No LLM)"]
        BUILTIN["Built-in Engines
        Python AST · Docker/Compose · CI/CD
        OpenAPI · AI/MCP · Supply Chain"]
        BINARIES["Local Scanner Binaries (subprocess)
        Semgrep · Trivy (IaC/SCA) · Bandit · Checkov
        OSV-Scanner · Gitleaks · Ruff · Gosec · ShellCheck"]
        ENRICH["Enrichment & Planning
        SCA Call-Graph Reachability
        Semantic File Grouping (Token-Bounded Bundles)"]
    end

    subgraph BB["Shared SQLite Blackboard (Hard State-Layer Invariants)"]
        DB[("blackboard.db (WAL)
        findings · coverage_ledger · workers · assets")]
        TRIG["SQLite CHECK + Triggers
        verifier_worker != author_worker
        Immutable Roles (auditor vs. verifier)"]
        LOG["audit_log.jsonl
        (Append-Only Audit Trail)"]
    end

    subgraph P1["Phase 1 · Parallel Specialist Auditors (Progressive-Disclosure Playbooks)"]
        A1["auth-access
        web_auth.md"]
        A2["input-dataflow
        dataflow_injection.md"]
        A3["crypto-secrets
        crypto_secrets.md"]
        A4["container-config
        cloud_iac_cicd.md"]
        A5["ai-mcp-agentic
        ai_llm_mcp.md"]
    end

    subgraph P2["Phase 2 · Independent Adversarial Verification"]
        VER["Independent Verifier(s)
        verifier_falsification.md
        Disproves both SAST & LLM candidates"]
        V_OK["verified
        vulnerability | hardening_note
        + preconditions & test refs"]
        V_NV["needs_validation
        severity: unassigned
        + unresolved_question"]
        V_NO["rejected
        False positives & duplicates"]
    end

    subgraph P3["Phase 3 · Deterministic Validation, Exports & Remediation (No LLM)"]
        VAL["run_validator.py
        Disk line bounds · SoD · Roles · Coverage"]
        EXP["Audit Artifacts
        report.sarif · report.md · NEEDS-VALIDATION.md
        custom_semgrep_rules.yml · sbom.cdx.json
        threat_model_and_compliance.md"]
        PR["CI & PR Integration
        github_pr_review.json · gitlab_mr_review.json
        CI Policy Gate (critical/high)"]
        FIX["Closed-Loop Patch Verifier
        Isolated git worktree + regression tests
        (Target repo never modified)"]
    end

    REPO --> BUILTIN
    REPO --> BINARIES
    POLICY --> BUILTIN
    POLICY --> BINARIES
    ENTRY --> P0

    BUILTIN --> ENRICH
    BINARIES --> ENRICH
    ENRICH -->|"Seed candidates & coverage units"| DB
    DB --- TRIG
    DB --- LOG

    DB -->|"Read assigned bundles"| P1
    REPO -.->|"Read-only source inspection"| P1
    A1 & A2 & A3 & A4 & A5 -->|"add-finding (candidate) + update coverage"| DB

    DB -->|"Review ALL candidates (SAST + Specialists)"| VER
    REPO -.->|"Read-only falsification"| VER
    VER --> V_OK & V_NV & V_NO
    V_OK & V_NV & V_NO -->|"verify-finding (checked by SQLite triggers)"| DB

    DB --> VAL
    REPO -.->|"Verify file & line bounds"| VAL
    VAL -->|"Passed"| EXP
    VAL -->|"Passed"| PR
    VAL -->|"Verified findings"| FIX

    classDef phase0 fill:#eef6ff,stroke:#2563eb,color:#0f172a
    classDef state fill:#fef3c7,stroke:#d97706,color:#0f172a
    classDef phase1 fill:#f0fdf4,stroke:#16a34a,color:#0f172a
    classDef phase2 fill:#faf5ff,stroke:#7c3aed,color:#0f172a
    classDef phase3 fill:#f8fafc,stroke:#334155,color:#0f172a
    classDef ok fill:#dcfce7,stroke:#15803d,color:#052e16
    classDef warn fill:#fef9c3,stroke:#ca8a04,color:#422006
    classDef rej fill:#fee2e2,stroke:#dc2626,color:#450a0a

    class BUILTIN,BINARIES,ENRICH phase0
    class DB,TRIG,LOG state
    class A1,A2,A3,A4,A5 phase1
    class VER phase2
    class VAL,EXP,PR,FIX phase3
    class V_OK ok
    class V_NV warn
    class V_NO rej
```

### Mechanical Separation of Duties & Verification Flow

Rules enforced only in prompts drift over long runs. `sec-audit-swarm` enforces separation of duties and immutable roles directly inside **SQLite `CHECK` constraints and triggers**:

```mermaid
sequenceDiagram
    autonumber
    participant C as Coordinator
    participant DB as SQLite Blackboard (CHECK + Triggers)
    participant A as Specialist Auditor (role: auditor)
    participant V as Independent Verifier (role: verifier)
    participant G as Validator & Exporter

    C->>DB: init target_repo (Phase 0 scanners + coverage ledger)
    C->>DB: register-worker (auditor, verifier — immutable per run)
    A->>DB: add-finding (status=candidate, author=cms-auth)
    Note over A,DB: Self-approval or cross-auditor verification attempt
    A--xDB: verify-finding (verifier=cms-auth or role=auditor) — REJECTED by SQLite
    V->>DB: Read candidate + re-read source, callers, middleware, tests on disk
    V->>DB: verify-finding (verified | needs_validation | rejected)
    Note over DB: SQLite verifies verifier != author & role != auditor
    C->>G: validate-run (disk line bounds, SoD, roles, coverage %)
    G-->>C: Export SARIF 2.1.0, PR Review JSON, Semgrep Rules, SBOM & CI Gate
```

---

## Key Capabilities

- **Deterministic Polyglot Preflight (Offline):** Orchestrates built-in Python AST / Dockerfile / Compose / Secret analyzers alongside local `semgrep` (**33** baseline rules + **132** vendored AI/MCP best-practice rules), `bandit`, `ruff`, `gosec`, `cppcheck`, `shellcheck`, `gitleaks`, `trivy` (IaC + SCA), `checkov`, `osv-scanner`, and `zizmor`.
- **AI, LLM & MCP Server Security Scanner:** Dedicated AST and config checks for MCP tool command injection, SSRF, path traversal, tool poisoning, unpinned `npx`/`uvx`, plaintext `mcp.json` secrets, wildcard `autoApprove`, unsafe ML deserialization (`torch.load`), and hidden Unicode directives.
- **SCA Static Call-Graph Reachability:** Classifies dependency CVEs as `reachable_direct`, `imported_only`, or `transitive_or_unused` across Python, JS/TS, and Go.
- **Semantic File Grouping & Coverage Ledger:** Groups coupled files into token-bounded domain bundles (`G-XXX`) and tracks per-unit audit completion (`audited`, `not_applicable`, `pending`, `stale_needs_revalidation`) with SHA-256 additive `--resume-from` support.
- **SQLite-Enforced Separation of Duties & 3-State Verdicts:** SQLite WAL blackboard (`blackboard.db`) + append-only `audit_log.jsonl` enforces `verifier_worker != author_worker` and immutable worker roles (`auditor` vs. `verifier` vs. `coordinator`) via **database-level `CHECK` constraints and triggers**, separates `vulnerability` vs. defense-in-depth `hardening_note`, and forces `needs_validation` items to `severity: unassigned` + explicit `unresolved_question` (exported to `NEEDS-VALIDATION.md`).
- **Disclosure-Grade Verifier Metadata:** Tracks `verification_tier` (`static_verified` vs. `runtime_reproduced`), `preconditions`, `mitigated_paths`, and `existing_test_refs` across Markdown, JSON, and SARIF 2.1.0.
- **Diff-Anchored GitHub & GitLab PR Reviews:** Parses `git diff --unified=0` hunks, verifies disk line bounds, auto-corrects minor line drift, and exports ready-to-post `github_pr_review.json`, `gitlab_mr_review.json`, and `pr_review_comment.md`.
- **Rule-Routing Debugger & Per-Repo Policy:** `.sec-audit-rules.json` supports custom regex rules, scanner disables, path exclusions, and severity overrides; `rules-check <target> <file>` explains exactly which scanners and rules apply to any file.
- **Closed-Loop Non-Destructive Remediation:** Generates unified `.diff` patches + defensive regression unit tests and verifies them inside ephemeral temporary Git worktrees without ever modifying the target repository.
- **Audit-Grade Exports:** Emits `report.sarif` (SARIF 2.1.0), `report.md`, `NEEDS-VALIDATION.md`, `findings.json`, `coverage-ledger.json`, `validation_report.json`, `custom_semgrep_rules.yml`, `threat_model_and_compliance.md` (Mermaid trust-boundary diagram + 6-framework compliance matrix), and `sbom.cdx.json` (CycloneDX SBOM).
- **Zero-Dependency Stdio MCP Server:** Exposes 10 defensive tools over JSON-RPC 2.0 (`sec-audit-swarm mcp-server`) for Antigravity, Claude Code, Cursor, VS Code, or any MCP client.

---

## Installation

`sec-audit-swarm` requires **Python 3.10+** and has **zero required Python runtime dependencies** (stdlib only).

```bash
git clone https://github.com/mesutgungor/sec-audit-swarm.git
cd sec-audit-swarm
python3 -m pip install -e .
```

### Optional Local Scanner Binaries (Recommended)
Install any subset of local scanners you want `init` to auto-detect and orchestrate:
```bash
# macOS (Homebrew)
brew install semgrep bandit ruff trivy checkov osv-scanner gitleaks shellcheck gosec cppcheck zizmor
```

---

## Quick Start

### 1. Standalone CLI Audit
```bash
# 1. Run static preflight & seed coverage ledger
sec-audit-swarm init /path/to/repo --db audit_state/blackboard.db

# 2. Inspect status, coverage ledger, and semantic file groups
sec-audit-swarm status --db audit_state/blackboard.db
sec-audit-swarm coverage list --db audit_state/blackboard.db
sec-audit-swarm group-files /path/to/repo --max-tokens 12000

# 3. Debug which scanners, Semgrep rules, and custom policies apply to a file
sec-audit-swarm rules-check /path/to/repo path/to/file.py

# 4. Register immutable worker roles & independently verify findings (verifier != author)
sec-audit-swarm register-worker --db audit_state/blackboard.db --worker cms-auth --role auditor
sec-audit-swarm register-worker --db audit_state/blackboard.db --worker static-verifier --role verifier
sec-audit-swarm verify-finding F-001 --db audit_state/blackboard.db \
  --verdict verified --verifier static-verifier --kind vulnerability \
  --preconditions "Default config" --rationale "Confirmed unmitigated sink."

# 5. Deterministically validate integrity & export all 9 audit artifacts
sec-audit-swarm validate-run --db audit_state/blackboard.db
sec-audit-swarm export --db audit_state/blackboard.db --out audit_state

# 6. Export diff-anchored GitHub/GitLab PR review & evaluate CI policy gate
sec-audit-swarm pr-review --db audit_state/blackboard.db --base-ref main --out audit_state
sec-audit-swarm gate --db audit_state/blackboard.db --fail-on critical,high
```

### 2. Antigravity Plugin (Native Swarm & `run_workflow`)
This repository is packaged as a native **Antigravity Plugin** (`plugin.json`, `skills/defensive-audit-swarm/`, `rules/AGENTS.md`, `mcp_config.json`, `assets/logo.svg`).

To install locally in Antigravity:
```bash
cp -R . ~/.gemini/config/plugins/sec-audit-swarm
```
Then invoke `/defensive-audit-swarm <TARGET_DIR>` to launch either:
- **Mode 1 (Native Interactive Swarm):** Parallel domain specialists (`auth-access`, `input-dataflow`, `crypto-secrets`, `container-config`, `ai-mcp-agentic`) + independent adversarial verifier(s) on the live Swarm board.
- **Mode 2 (Deterministic `run_workflow`):** Automated phased pipeline via `workflows/defensive_audit_workflow.py` (including Phase 2.5 Coverage Critic and Phase 4 pre-export validation).

### 3. MCP Server (Antigravity, Claude Code, Cursor, VS Code)
Add `sec-audit-swarm` to your MCP client configuration:
```json
{
  "mcpServers": {
    "sec-audit-swarm": {
      "command": "python3",
      "args": ["-m", "sec_audit", "mcp-server"]
    }
  }
}
```
Exposed MCP tools: `sec_audit_scan`, `sec_audit_rules_check`, `sec_audit_group_files`, `sec_audit_reachability`, `sec_audit_list_findings`, `sec_audit_coverage_ledger`, `sec_audit_validate_run`, `sec_audit_pr_review`, `sec_audit_export`, and `sec_audit_gate`.

### 4. Incremental PR Mode, Additive Resume & Repo Policy
- **Git-diff PR scoping:** `sec-audit-swarm init /path/to/repo --since main`
- **Additive multi-run resume:** `sec-audit-swarm init /path/to/repo --resume-from <PREV_RUN_ID>` (carries forward SHA-256-unchanged coverage units and verdicts; marks modified files `stale_needs_revalidation`).
- **Suppressions:** Place `.sec-audit-ignore` in your target repo (`CWE-328`, `fp:<hash>`, `file.py:42`, `vendor/`).
- **Custom rules & overrides:** Place `.sec-audit-rules.json` in your target repo to add custom regex rules, disable specific scanners/CWEs, exclude globs, or override severities by path.

---

## Repository Structure

```text
sec-audit-swarm/
├── plugin.json                        # Antigravity Plugin manifest
├── mcp_config.json                    # Stdio MCP Server definition
├── pyproject.toml                     # Python package & CLI entrypoints
├── rules/AGENTS.md                    # Defensive audit workspace/plugin rules
├── skills/defensive-audit-swarm/      # Skill + 7 modular domain playbooks
├── assets/logo.svg                    # Plugin icon
├── sec_audit/                         # Core engine (blackboard, scanners, MCP, exports)
│   └── rules/                         # Bundled offline Semgrep baseline + AI/MCP rules
├── workflows/                         # Antigravity run_workflow pipelines
├── sample_app/                        # Intentional test fixture for smoke-testing
└── tests/                             # Unit & integration test suite
```

## Defensive Scope
`sec-audit-swarm` is strictly an **offline, static, defensive auditing and hardening toolkit**. It does not generate exploit payloads or perform active network probing against live services.

## License
MIT License — see [LICENSE](./LICENSE).
