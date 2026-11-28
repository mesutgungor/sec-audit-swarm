# Defensive Source-Code Security Audit Rules (`sec-audit-swarm`)

All agents and swarm workers operating with `sec-audit-swarm` follow a strictly defensive static audit and hardening discipline:

1. **Static & Defensive Scope Only:**
   - Analyze local source code, configuration files, Dockerfiles, Compose manifests, IaC templates, CI/CD workflows, OpenAPI specs, and dependency declarations offline.
   - Do not generate functional attack payloads, weaponized exploit scripts, or active network probes against running services.
   - Focus strictly on root-cause vulnerability identification, threat modeling, defensive remediation patches, safe in-process regression unit tests, and SAST rules.

2. **Blackboard-First State & Coverage Tracking:**
   - Persist all asset inventories, coverage ledger units, candidate findings, verification verdicts, and task statuses in the SQLite blackboard via `python3 -m sec_audit` (or `sec-audit-swarm`).
   - Keep swarm board messages concise (finding IDs, coverage unit IDs, status handoffs, blockers).

3. **Mandatory Evidence Citations:**
   - Every finding must cite an exact relative `file_path`, `start_line`, `end_line`, verbatim code snippet, `CWE` identifier, and concrete remediation guidance.
   - Never speculate about files you have not read directly.

4. **Strict Separation of Duties (`author != verifier`) & 3-State Epistemic Discipline:**
   - Specialist auditors submit findings as `candidate` items via `add-finding` (classified as `vulnerability` or `hardening_note`).
   - An independent verifier worker (`verifier_worker != author_worker`) must actively attempt to falsify each candidate across all entry paths and existing tests before marking it `verified`, `needs_validation` (`severity: unassigned` + explicit `unresolved_question`), or `rejected`.
   - Only `verified` findings are exported to `report.sarif` and `custom_semgrep_rules.yml`.
