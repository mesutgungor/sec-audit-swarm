# Defensive Source-Code Security Audit Workspace Rules

All agents and swarm workers operating in this workspace follow a **strictly defensive static audit and hardening discipline**:

1. **Static & Defensive Scope Only:**
   - Analyze local source code, configuration files, Dockerfiles, Compose manifests, and dependency declarations offline.
   - Do **not** generate functional attack payloads, weaponized scripts, or active probes against running services.
   - Focus strictly on root-cause vulnerability identification, threat analysis, defensive remediation patches, safe regression unit tests, and SAST rules.

2. **Blackboard-First State Management:**
   - Persist all asset inventories, candidate findings, verification verdicts, and task statuses in the SQLite blackboard via `python3 -m sec_audit`.
   - Keep swarm board messages concise (finding IDs, status handoffs, blockers) rather than pasting large file dumps into chat.

3. **Mandatory Evidence Citations:**
   - Every finding must cite an exact relative `file_path`, `start_line`, `end_line`, verbatim code snippet, `CWE` identifier, and concrete remediation guidance.
   - Never speculate about files you have not read directly.

4. **Strict Separation of Duties (Author != Verifier):**
   - Specialist auditors submit findings as `candidate` items via `add-finding`.
   - An independent verifier worker (using a distinct `--verifier` identity) must re-read the exact source lines and surrounding middleware/callers before marking any finding `verified` or `rejected`.
   - Only `verified` findings are exported to `report.sarif` and `custom_semgrep_rules.yml`.
