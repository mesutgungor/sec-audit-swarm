# Defensive Audit Specialist Rubrics (Modular Playbook Index)

All findings must be grounded in actual source files read on disk and cite exact
`file_path`, `start_line`, `end_line`, and a verbatim code snippet.

Load only the modular domain playbook matching your assigned role to keep context tight:

- **`auth-access`** -> [web_auth.md](./web_auth.md)
- **`input-dataflow`** -> [dataflow_injection.md](./dataflow_injection.md)
- **`crypto-secrets`** -> [crypto_secrets.md](./crypto_secrets.md)
- **`container-config`** -> [cloud_iac_cicd.md](./cloud_iac_cicd.md)
- **`ai-mcp-agentic`** -> [ai_llm_mcp.md](./ai_llm_mcp.md)
- **`static-verifier`** -> [verifier_falsification.md](./verifier_falsification.md)

## Quick Summary of Verdict & Classification Discipline
- **3 Verdict States:** `verified` | `needs_validation` (`severity: unassigned` + exact `unresolved_question`) | `rejected`.
- **2 Finding Kinds:** `vulnerability` (real boundary flaw) vs. `hardening_note` (defense-in-depth improvement; non-blocking in CI gate by default).
- **Coverage Ledger Discipline:** Every specialist updates its assigned `coverage_ledger` units (`G-XXX`, `R-XXX`) to `audited` or `not_applicable` so no surface is silently skipped.
