<p align="center">
  <img src="./assets/logo.svg" alt="sec-audit-swarm logo" width="76" />
</p>

<h1 align="center">sec-audit-swarm</h1>

<p align="center">
  <strong>Offline, multi-agent defensive source-code security audit swarm.</strong><br/>
  Python CLI · Antigravity Plugin · Zero-Dependency Stdio MCP Server
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-2563eb?style=flat-square" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/runtime%20deps-0%20(stdlib)-0f766e?style=flat-square" alt="Zero Runtime Dependencies" />
  <img src="https://img.shields.io/badge/mode-100%25%20offline%20%26%20read--only-15803d?style=flat-square" alt="100% Offline" />
  <img src="https://img.shields.io/badge/sast%20rules-233%20offline-7c3aed?style=flat-square" alt="233 Offline SAST Rules" />
  <img src="https://img.shields.io/badge/SoD-SQLite%20enforced-d97706?style=flat-square" alt="SQLite-Enforced SoD" />
  <img src="https://img.shields.io/badge/license-MIT-475569?style=flat-square" alt="MIT License" />
</p>

---

**`sec-audit-swarm`** combines **deterministic static scanners** (OpenGrep/Semgrep, Trivy, Bandit, Checkov, OSV, Gitleaks, PQC/CBOM) with **specialized LLM auditors** and **independent adversarial verifiers** coordinated through a SQLite blackboard.

- **Zero hallucinated scanner output** — real local binaries run offline before any LLM starts.
- **Hard invariants in SQLite, not prompts** — database `CHECK` constraints & triggers block self-verification (`verifier != author`) and role violations.
- **Strictly defensive & read-only** — never modifies your target repo, never generates exploit payloads, and never probes live services.

---

## Architecture

<p align="center">
  <img src="./assets/architecture.svg" alt="sec-audit-swarm Architecture Diagram" width="100%" />
</p>

<details>
<summary><strong>View Separation-of-Duties & Verification Sequence Diagram</strong></summary>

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
    G-->>C: Export SARIF 2.1.0, PR Review JSON, Semgrep Rules, SBOM/CBOM & CI Gate
```

</details>

---

## Core Capabilities

### 1. Repo-Aware Static Scanning (Offline)

Scanners and rule packs activate **only when matching files exist** (e.g., IaC scanners skip pure app repos; mobile rules skip MCP servers).

| Capability | Engines & Rules | What It Covers |
| :--- | :--- | :--- |
| **Pattern & Cross-Function Taint** | **OpenGrep** (`--taint-intrafile`, preferred) or **Semgrep** | **233 offline rules** across Python, JS/TS, Go, Java, Kotlin, Swift, C/C++, PHP, Ruby, Rust, YAML, HCL, XML |
| **Polyglot SAST & Secrets** | Built-in Python AST + `bandit`, `ruff`, `gosec`, `cppcheck`, `shellcheck`, `brakeman`, `gitleaks` | Injection, XSS, SSRF, auth/JWT flaws, unsafe deserialization, hardcoded credentials |
| **Cloud, IaC & CI/CD** | Built-in Docker/Compose/CI + `trivy`, `checkov`, `zizmor` | GitHub Actions `pull_request_target` / script injection, K8s RBAC & pods, Terraform IAM/IMDSv1 |
| **Mobile & JVM** | Bundled OWASP MASVS & JVM Semgrep packs | iOS Swift & `Info.plist`, Android Kotlin/Java/`AndroidManifest.xml`, Java/Spring XXE/SpEL/Zip Slip |
| **AI, LLM & MCP Rug-Pulls** | Dedicated Python AST + JS/TS + config scanner + **`mcp-pin`** | Tool poisoning, runtime `__doc__`/schema mutation, `list_changed` rug pulls, remote tool schemas, SHA-256 schema drift |
| **SCA & Reachability** | `trivy` + `osv-scanner` + static call-graph index | Classifies CVEs as `reachable_direct`, `imported_only`, or `transitive_or_unused` (Python/JS/Go) |

<details>
<summary><strong>Breakdown of the 233 Bundled Offline OpenGrep / Semgrep Rules</strong></summary>

| Pack | Rules | Focus |
| :--- | :---: | :--- |
| `baseline_rules.yml` | 33 | Core polyglot baseline across 12+ languages & Docker/Compose |
| `advanced/taint_injection_ssrf.yml` | 10 | `mode: taint` SQLi, SSRF, Path Traversal, SSTI, Cmd Injection, Prototype Pollution, Open Redirect (with sanitizers) |
| `advanced/auth_jwt_crypto.yml` | 12 | JWT `alg: none`, dynamic `mark_safe`, `@csrf_exempt`, timing-attack `==`, AES-ECB/static IV, Tar Slip, XXE, CORS |
| `advanced/cloud_k8s_cicd.yml` | 9 | GitHub Actions, Kubernetes RBAC/Pod security, Terraform IMDSv1/IAM/Security Groups |
| `advanced/mcp_agentic_rugpull.yml` | 5 | MCP rug-pull metadata mutation, taint-mode remote tool description, `setTimeout` mutation, RAG ACL bypass |
| `advanced/mobile_ios_android.yml` | 17 | OWASP MASVS rules for iOS Swift/`Info.plist` & Android Kotlin/Java/`AndroidManifest.xml` |
| `advanced/jvm_java_kotlin.yml` | 10 | Java/Kotlin AES-ECB default, XXE, Spring SpEL/CSRF, Zip Slip, `Random`, Kotlin SQLi |
| `pqc_rules.yml` | 5 | Quantum-vulnerable RSA, ECC, Ed25519, DSA/DH key generation |
| `semgrep_ai/` | 132 | Vendored AI/LLM SDK security best-practice rules |

</details>

---

### 2. Multi-Agent Swarm & Hard State Invariants

- **SQLite-Enforced Separation of Duties:** `CHECK` constraints and triggers in `blackboard.db` reject self-verification (`verifier != author`), cross-auditor verification, verifier authoring, and mid-run role changes.
- **Coverage Ledger & Additive Resume:** Splits files into token-bounded domain bundles (`G-XXX`) and tracks every unit (`audited`, `not_applicable`, `stale_needs_revalidation`) with SHA-256 `--resume-from`.
- **3-State Epistemic Verdicts:** Separates confirmed `verified` findings (`vulnerability` vs. `hardening_note`), `needs_validation` items (mechanically cleared to `severity: unassigned` + `unresolved_question`), and `rejected` FPs.
- **Disclosure-Grade Verification:** Independent verifiers attempt to disprove every candidate and record `verification_tier`, `preconditions`, `mitigated_paths`, and `existing_test_refs`.

---

### 3. Threat Modeling, PQC Readiness & Supply Chain

| Feature | Command | Output |
| :--- | :--- | :--- |
| **STRIDE + Agentic AI Threat Model** | `sec-audit-swarm threat-model` | STRIDE matrix + auto-detected **CSA MAESTRO (7-layer)**, **OWASP Agentic (`ASI01–ASI10`)**, **MITRE ATLAS**, and **NIST AI RMF** for AI/MCP repos |
| **PQC Readiness & CBOM 1.6** | `sec-audit-swarm pqc-check` | Inventories Shor-vulnerable / Grover-weakened / NIST FIPS 203–205 primitives (`cbom.cdx.json` + `pqc_readiness.md`, optional `cbomkit-theia`) |
| **MCP Tool-Schema Pinning** | `sec-audit-swarm mcp-pin` | Canonical SHA-256 tool lockfiles and Git-ref drift detection to catch silent PR rug pulls |
| **PR Reviews & Worktree Patches** | `sec-audit-swarm pr-review` / `verify-remediations` | Diff-hunk-anchored GitHub/GitLab inline JSON + non-destructive patch & regression test verification in ephemeral Git worktrees |

---

## Installation

Requires **Python 3.10+** with **zero Python runtime dependencies** (stdlib only).

```bash
git clone https://github.com/mesutgungor/sec-audit-swarm.git
cd sec-audit-swarm
python3 -m pip install -e .
```

**Optional local scanners** (`init` auto-detects whatever is installed and skips the rest; prefers **OpenGrep** with `--taint-intrafile` when available):

```bash
# macOS (Homebrew)
brew install opengrep/tap/opengrep semgrep bandit ruff trivy checkov osv-scanner gitleaks shellcheck gosec cppcheck zizmor
```

---

## Quick Start

### 1. CLI Workflow

```bash
# Scan a repository (repo-aware preflight + coverage ledger)
sec-audit-swarm init /path/to/repo --db audit_state/blackboard.db

# Optional: force engine, PR diff scope, or additive resume
sec-audit-swarm init /path/to/repo --sast-engine opengrep --since main
sec-audit-swarm init /path/to/repo --resume-from <PREV_RUN_ID>

# Register immutable worker roles & verify a candidate (verifier != author)
sec-audit-swarm register-worker --db audit_state/blackboard.db --worker cms-auth --role auditor
sec-audit-swarm register-worker --db audit_state/blackboard.db --worker static-verifier --role verifier
sec-audit-swarm verify-finding F-001 --db audit_state/blackboard.db \
  --verdict verified --verifier static-verifier --kind vulnerability \
  --preconditions "Default config" --rationale "Confirmed unmitigated sink."

# Validate integrity, export artifacts, and run CI policy gate
sec-audit-swarm validate-run --db audit_state/blackboard.db
sec-audit-swarm export --db audit_state/blackboard.db --out audit_state
sec-audit-swarm pr-review --db audit_state/blackboard.db --base-ref main --out audit_state
sec-audit-swarm gate --db audit_state/blackboard.db --fail-on critical,high
```

**Standalone security utilities:**

```bash
sec-audit-swarm pqc-check /path/to/repo --out audit_state                 # PQC readiness + CycloneDX 1.6 CBOM
sec-audit-swarm threat-model --db audit_state/blackboard.db --out audit_state  # STRIDE + MAESTRO / MITRE ATLAS
sec-audit-swarm mcp-pin /path/to/repo --base-ref main --fail-on-drift     # Catch silent MCP tool rug-pull drift
sec-audit-swarm rules-check /path/to/repo path/to/file.py                 # Debug which scanners/rules apply to a file
```

### 2. Antigravity Plugin (Native Swarm & `run_workflow`)

```bash
cp -R . ~/.gemini/config/plugins/sec-audit-swarm
```

Run `/defensive-audit-swarm <TARGET_DIR>` for either:
- **Mode 1 — Native Interactive Swarm:** Parallel domain specialists (`auth-access`, `input-dataflow`, `crypto-secrets`, `container-config`, `ai-mcp-agentic`) + independent adversarial verifier(s).
- **Mode 2 — Automated Pipeline:** Phased execution via `workflows/defensive_audit_workflow.py`.

### 3. Stdio MCP Server (Antigravity, Claude Code, Cursor, VS Code)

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

<details>
<summary><strong>All 13 Exposed MCP Tools & Exported Artifacts</strong></summary>

**MCP Tools (JSON-RPC 2.0 stdio):**
`sec_audit_scan` · `sec_audit_pqc_check` · `sec_audit_threat_model` · `sec_audit_mcp_pin` · `sec_audit_rules_check` · `sec_audit_group_files` · `sec_audit_reachability` · `sec_audit_list_findings` · `sec_audit_coverage_ledger` · `sec_audit_validate_run` · `sec_audit_pr_review` · `sec_audit_export` · `sec_audit_gate`

**Exported Audit Artifacts (`sec-audit-swarm export`):**

| File | Purpose |
| :--- | :--- |
| `report.sarif` | SARIF 2.1.0 for GitHub Code Scanning / IDE integration |
| `report.md` & `findings.json` | Human-readable & structured verified findings with disclosure metadata |
| `NEEDS-VALIDATION.md` | Unresolved findings requiring environment/runtime confirmation |
| `threat_model_and_compliance.md` | STRIDE + conditional CSA MAESTRO/OWASP Agentic/MITRE ATLAS + 6-framework compliance matrix |
| `sbom.cdx.json` & `cbom.cdx.json` | CycloneDX SBOM + CycloneDX 1.6 Cryptographic Bill of Materials |
| `pqc_readiness.md` | Post-Quantum Cryptography posture & NIST FIPS 203/204/205 migration roadmap |
| `custom_semgrep_rules.yml` | Generated regression SAST rules for verified findings |
| `coverage-ledger.json` & `validation_report.json` | Audit coverage proof & deterministic pre-export integrity checks |
| `github_pr_review.json` / `gitlab_mr_review.json` | Diff-hunk-anchored inline PR review payloads (`pr-review`) |

**Per-Repository Policy Files:**
- `.sec-audit-ignore` — suppress known false positives (`CWE-328`, `fp:<hash>`, `file.py:42`, `vendor/`)
- `.sec-audit-rules.json` — custom regex rules, scanner disables, path exclusions, and severity overrides

</details>

---

## Repository Structure

```text
sec-audit-swarm/
├── plugin.json                        # Antigravity Plugin manifest
├── mcp_config.json                    # Stdio MCP Server definition
├── pyproject.toml                     # Python package & CLI entrypoints
├── rules/AGENTS.md                    # Defensive audit workspace/plugin rules
├── skills/defensive-audit-swarm/      # Skill + 7 modular domain playbooks
├── assets/                            # Plugin icon & README architecture SVG
├── sec_audit/                         # Core engine (blackboard, scanners, PQC, threat model, MCP)
│   └── rules/                         # 233 bundled offline OpenGrep / Semgrep rules
├── workflows/                         # Antigravity run_workflow pipelines
├── sample_app/                        # Intentional test fixture for smoke-testing
└── tests/                             # 26 unit & integration tests
```

## Defensive Scope & License

`sec-audit-swarm` is strictly an **offline, static, defensive auditing and hardening toolkit**. It does not generate exploit payloads or perform active network probing against live services.

Licensed under the **MIT License** — see [LICENSE](./LICENSE).
