"""Deterministic Rule-Routing Debugger & Per-Repo Custom Policy Engine.

Inspired by `alibaba/open-code-review`'s rule-matching & `rules check` workflow:
  - Loads per-repository custom rules and policy overrides from `.sec-audit-rules.json`
  - Executes lightweight custom regex rules against matching files
  - Applies path exclusions, CWE disables, and path/CWE severity overrides
  - Explains *why* every scanner, Semgrep ruleset, custom rule, and ignore rule
    applies (or does not apply) to any given file (`rules-check <target> <file>`).
"""

from __future__ import annotations

import fnmatch
import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sec_audit.git_diff import IgnoreRules, load_ignore_rules

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}
DEFAULT_SEMGREP_RULES = Path(__file__).resolve().parent / "rules" / "baseline_rules.yml"
DEFAULT_SEMGREP_ADVANCED_RULES = Path(__file__).resolve().parent / "rules" / "advanced"
DEFAULT_SEMGREP_PQC_RULES = Path(__file__).resolve().parent / "rules" / "pqc_rules.yml"
DEFAULT_SEMGREP_AI_RULES = Path(__file__).resolve().parent / "rules" / "semgrep_ai"

LANGUAGE_BY_SUFFIX: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".jsx": "javascript",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".rs": "rust",
    ".swift": "swift",
    ".scala": "scala",
    ".sql": "sql",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".xml": "xml",
    ".plist": "xml",
    ".json": "json",
    ".toml": "toml",
    ".env": "dotenv",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".tf": "terraform",
    ".tfvars": "terraform",
    ".hcl": "hcl",
    ".bicep": "bicep",
    ".graphql": "graphql",
    ".gql": "graphql",
    ".md": "markdown",
}

IAC_SUFFIXES = {".tf", ".tfvars", ".hcl", ".bicep"}

DEPENDENCY_FILENAMES = {
    "requirements.txt",
    "requirements.in",
    "pyproject.toml",
    "poetry.lock",
    "pipfile",
    "pipfile.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.mod",
    "go.sum",
    "cargo.toml",
    "cargo.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gemfile",
    "gemfile.lock",
    "composer.json",
    "composer.lock",
}


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a POSIX path glob (supporting `**`, `**/`, `*`, `?`) into a regex."""
    i = 0
    n = len(pattern)
    out = ["^"]
    while i < n:
        if pattern[i : i + 3] == "**/":
            out.append("(?:.*/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _glob_matches(rel_path: str, pattern: str) -> bool:
    """Match a POSIX relative path against glob patterns including `**/` segments."""
    pat = pattern.strip().lstrip("./")
    rel = rel_path.strip().lstrip("./")
    if not pat:
        return False
    if pat.endswith("/"):
        prefix = pat.rstrip("/")
        return rel == prefix or rel.startswith(prefix + "/")
    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        if rel == prefix or rel.startswith(prefix + "/"):
            return True
    if _glob_to_regex(pat).match(rel) is not None:
        return True
    return fnmatch.fnmatch(rel, pat)


@dataclass
class CustomRule:
    id: str
    title: str
    pattern: str
    cwe_id: str = "CWE-200"
    owasp_ref: str = ""
    category: str = "custom-policy"
    severity: str = "medium"
    remediation: str = "Review and remediate according to repository security policy."
    paths: list[str] = field(default_factory=lambda: ["**/*"])
    exclude_paths: list[str] = field(default_factory=list)
    enabled: bool = True

    def matches_file(self, rel_path: str) -> tuple[bool, str]:
        if not self.enabled:
            return False, "Rule is explicitly disabled (`enabled: false`)"
        for ex in self.exclude_paths:
            if _glob_matches(rel_path, ex):
                return False, f"Excluded by rule exclude_paths pattern `{ex}`"
        if not self.paths:
            return True, "Matches all paths (empty paths list)"
        for inc in self.paths:
            if _glob_matches(rel_path, inc):
                return True, f"Matched rule path glob `{inc}`"
        return False, f"File does not match any rule path globs ({', '.join(self.paths)})"


@dataclass
class SeverityOverride:
    severity: str
    path_glob: str = "**/*"
    cwe_id: str = ""
    reason: str = ""

    def matches(self, rel_path: str, cwe_id: str) -> bool:
        if self.cwe_id and self.cwe_id.upper() != cwe_id.upper():
            return False
        return _glob_matches(rel_path, self.path_glob)


@dataclass
class RepoPolicy:
    policy_file: str | None = None
    disabled_scanners: set[str] = field(default_factory=set)
    disabled_cwes: set[str] = field(default_factory=set)
    disabled_rule_ids: set[str] = field(default_factory=set)
    exclude_paths: list[str] = field(default_factory=list)
    severity_overrides: list[SeverityOverride] = field(default_factory=list)
    custom_rules: list[CustomRule] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    def is_path_excluded(self, rel_path: str) -> str | None:
        for pat in self.exclude_paths:
            if _glob_matches(rel_path, pat):
                return pat
        return None


def load_repo_policy(target_dir: str | Path) -> RepoPolicy:
    """Load `.sec-audit-rules.json` (or `.sec-audit/rules.json`) from `target_dir` if present."""
    root = Path(target_dir).resolve()
    candidates = [
        root / ".sec-audit-rules.json",
        root / ".sec-audit" / "rules.json",
    ]
    policy_path = next((p for p in candidates if p.is_file()), None)
    if policy_path is None:
        return RepoPolicy()

    policy = RepoPolicy(policy_file=policy_path.relative_to(root).as_posix())
    try:
        data = json.loads(policy_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        policy.parse_errors.append(f"Failed to parse {policy.policy_file}: {exc}")
        return policy

    if not isinstance(data, dict):
        policy.parse_errors.append(f"{policy.policy_file} root must be a JSON object")
        return policy

    for s in data.get("disabled_scanners", []) or []:
        if isinstance(s, str) and s.strip():
            policy.disabled_scanners.add(s.strip().lower())

    for c in data.get("disabled_cwes", []) or []:
        if isinstance(c, str) and c.strip():
            policy.disabled_cwes.add(c.strip().upper())

    for rid in data.get("disabled_rule_ids", []) or []:
        if isinstance(rid, str) and rid.strip():
            policy.disabled_rule_ids.add(rid.strip())

    for pat in data.get("exclude_paths", []) or []:
        if isinstance(pat, str) and pat.strip():
            policy.exclude_paths.append(pat.strip())

    for ov in data.get("severity_overrides", []) or []:
        if not isinstance(ov, dict):
            continue
        sev = str(ov.get("severity", "")).lower().strip()
        if sev not in VALID_SEVERITIES:
            policy.parse_errors.append(f"Invalid severity_override severity: {sev!r}")
            continue
        policy.severity_overrides.append(
            SeverityOverride(
                severity=sev,
                path_glob=str(ov.get("path_glob") or "**/*"),
                cwe_id=str(ov.get("cwe_id") or "").upper().strip(),
                reason=str(ov.get("reason") or ""),
            )
        )

    for idx, raw_rule in enumerate(data.get("custom_rules", []) or []):
        if not isinstance(raw_rule, dict):
            continue
        rid = str(raw_rule.get("id") or f"custom-rule-{idx + 1}").strip()
        pat = str(raw_rule.get("pattern") or "").strip()
        title = str(raw_rule.get("title") or rid).strip()
        if not pat:
            policy.parse_errors.append(f"Custom rule {rid!r} missing regex `pattern`")
            continue
        try:
            re.compile(pat)
        except re.error as exc:
            policy.parse_errors.append(f"Custom rule {rid!r} has invalid regex: {exc}")
            continue
        sev = str(raw_rule.get("severity") or "medium").lower().strip()
        if sev not in VALID_SEVERITIES:
            sev = "medium"
        enabled = bool(raw_rule.get("enabled", True)) and rid not in policy.disabled_rule_ids
        policy.custom_rules.append(
            CustomRule(
                id=rid,
                title=title,
                pattern=pat,
                cwe_id=str(raw_rule.get("cwe_id") or "CWE-200").upper().strip(),
                owasp_ref=str(raw_rule.get("owasp_ref") or ""),
                category=str(raw_rule.get("category") or "custom-policy"),
                severity=sev,
                remediation=str(
                    raw_rule.get("remediation")
                    or "Remediate according to repository security policy."
                ),
                paths=[str(p) for p in (raw_rule.get("paths") or ["**/*"]) if isinstance(p, str)],
                exclude_paths=[
                    str(p) for p in (raw_rule.get("exclude_paths") or []) if isinstance(p, str)
                ],
                enabled=enabled,
            )
        )

    return policy


def apply_policy_to_finding(
    item: dict[str, Any],
    policy: RepoPolicy,
) -> tuple[dict[str, Any] | None, str | None]:
    """Filter or adjust a candidate finding using `.sec-audit-rules.json` policy.

    Returns `(updated_item, None)` if accepted, or `(None, reason)` if suppressed.
    """
    f_path = str(item.get("file_path") or "")
    cwe = str(item.get("cwe_id") or "").upper().strip()

    excluded_glob = policy.is_path_excluded(f_path)
    if excluded_glob is not None:
        return None, f"Excluded by repo policy path glob `{excluded_glob}`"

    if cwe and cwe in policy.disabled_cwes:
        return None, f"CWE `{cwe}` disabled by repo policy"

    updated = dict(item)
    for ov in policy.severity_overrides:
        if ov.matches(f_path, cwe):
            old_sev = str(updated.get("severity") or "medium")
            if old_sev != ov.severity:
                updated["severity"] = ov.severity
                note = f" [Repo policy severity override: {old_sev} -> {ov.severity}"
                if ov.reason:
                    note += f" ({ov.reason})"
                note += "]"
                updated["analysis"] = str(updated.get("analysis") or "") + note
            break

    return updated, None


def _extract_snippet(lines: list[str], line_no: int, radius: int = 2) -> str:
    if not lines:
        return ""
    start = max(1, line_no - radius)
    end = min(len(lines), line_no + radius)
    return "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))


def run_custom_repo_rules(
    target_dir: str | Path,
    lines_by_rel: dict[str, list[str]],
    policy: RepoPolicy | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run enabled regex custom rules from `.sec-audit-rules.json` against repo files."""
    pol = policy if policy is not None else load_repo_policy(target_dir)
    if not pol.custom_rules:
        return [], {
            "status": "skipped_no_rules",
            "policy_file": pol.policy_file,
            "rules_loaded": 0,
            "findings": 0,
        }

    compiled: list[tuple[CustomRule, re.Pattern[str]]] = []
    for rule in pol.custom_rules:
        if not rule.enabled:
            continue
        try:
            compiled.append((rule, re.compile(rule.pattern)))
        except re.error:
            continue

    findings: list[dict[str, Any]] = []
    for rel, lines in lines_by_rel.items():
        if pol.is_path_excluded(rel) is not None:
            continue
        for rule, regex in compiled:
            matches_file, _ = rule.matches_file(rel)
            if not matches_file:
                continue
            for idx, line in enumerate(lines, start=1):
                if regex.search(line):
                    findings.append(
                        {
                            "title": f"[{rule.id}] {rule.title}",
                            "category": rule.category,
                            "cwe_id": rule.cwe_id,
                            "owasp_ref": rule.owasp_ref,
                            "severity": rule.severity,
                            "file_path": rel,
                            "start_line": idx,
                            "end_line": idx,
                            "evidence_snippet": _extract_snippet(lines, idx),
                            "analysis": (
                                f"Matched repository custom policy rule `{rule.id}` "
                                f"from `{pol.policy_file}`."
                            ),
                            "remediation": rule.remediation,
                            "author_worker": "custom-repo-rule",
                        }
                    )

    return findings, {
        "status": "ok",
        "policy_file": pol.policy_file,
        "rules_loaded": len(compiled),
        "findings": len(findings),
    }


def _parse_semgrep_rule_ids_for_lang(rule_files: list[Path], lang: str) -> list[str]:
    """Lightweight offline YAML scanner to list Semgrep rule IDs matching `lang`."""
    lang_aliases = {lang.lower()}
    if lang == "javascript":
        lang_aliases.update({"js", "javascript"})
    elif lang == "typescript":
        lang_aliases.update({"ts", "typescript", "javascript", "js"})
    elif lang == "python":
        lang_aliases.update({"py", "python"})
    elif lang == "shell":
        lang_aliases.update({"bash", "sh", "shell"})
    elif lang == "cpp":
        lang_aliases.update({"c", "cpp"})
    elif lang in {"terraform", "hcl"}:
        lang_aliases.update({"hcl", "terraform"})
    elif lang in {"xml", "plist"}:
        lang_aliases.update({"xml"})

    matched: list[str] = []
    for rf in rule_files:
        if not rf.is_file():
            continue
        current_id: str | None = None
        try:
            for raw in rf.read_text(encoding="utf-8", errors="replace").splitlines():
                s = raw.strip()
                if s.startswith("- id:"):
                    current_id = s.split(":", 1)[1].strip().strip("\"'")
                elif current_id and s.startswith("languages:"):
                    langs_raw = s.split(":", 1)[1].strip().strip("[]")
                    langs = {x.strip().strip("\"'").lower() for x in langs_raw.split(",") if x.strip()}
                    if langs & lang_aliases or "generic" in langs:
                        matched.append(current_id)
        except OSError:
            continue
    return matched


def _parse_baseline_semgrep_rules_for_lang(lang: str) -> list[str]:
    return _parse_semgrep_rule_ids_for_lang([DEFAULT_SEMGREP_RULES], lang)


def _parse_advanced_semgrep_rules_for_lang(lang: str) -> list[str]:
    if not DEFAULT_SEMGREP_ADVANCED_RULES.is_dir():
        return []
    files = sorted(DEFAULT_SEMGREP_ADVANCED_RULES.rglob("*.yml")) + sorted(
        DEFAULT_SEMGREP_ADVANCED_RULES.rglob("*.yaml")
    )
    return _parse_semgrep_rule_ids_for_lang(files, lang)


def _parse_pqc_semgrep_rules_for_lang(lang: str) -> list[str]:
    return _parse_semgrep_rule_ids_for_lang([DEFAULT_SEMGREP_PQC_RULES], lang)


def _list_ai_semgrep_rule_files(lang: str) -> list[str]:
    if not DEFAULT_SEMGREP_AI_RULES.is_dir():
        return []
    lang_dir_map = {
        "python": "python",
        "javascript": "typescript",
        "typescript": "typescript",
        "go": "go",
        "java": "java",
        "json": "generic",
        "yaml": "generic",
    }
    target_sub = lang_dir_map.get(lang.lower())
    if not target_sub:
        return []
    files: list[str] = []
    for p in sorted(DEFAULT_SEMGREP_AI_RULES.rglob("*.yaml")) + sorted(
        DEFAULT_SEMGREP_AI_RULES.rglob("*.yml")
    ):
        rel = p.relative_to(DEFAULT_SEMGREP_AI_RULES).as_posix()
        parts = rel.lower().split("/")
        if target_sub in parts or "generic" in parts:
            files.append(rel)
    return files


def detect_file_language_and_type(rel_path: str) -> tuple[str, str]:
    p = Path(rel_path)
    name_lower = p.name.lower()
    suffix = p.suffix.lower()
    if "dockerfile" in name_lower:
        lang = "dockerfile"
    else:
        lang = LANGUAGE_BY_SUFFIX.get(suffix, "text")

    if name_lower in DEPENDENCY_FILENAMES:
        asset_type = "dependency_file"
    elif suffix in IAC_SUFFIXES or "dockerfile" in name_lower or "compose" in name_lower:
        asset_type = "iac_file"
    elif suffix in {".yml", ".yaml", ".toml", ".json"}:
        asset_type = "config_file"
    else:
        asset_type = "source_file"
    return lang, asset_type


def inspect_file_rules(target_dir: str | Path, file_path: str) -> dict[str, Any]:
    """Deterministic `rules-check` debugger: explain every scanner/rule decision for `file_path`."""
    root = Path(target_dir).resolve()
    raw_path = Path(file_path)
    if raw_path.is_absolute():
        try:
            rel_path = raw_path.resolve().relative_to(root).as_posix()
        except ValueError:
            rel_path = raw_path.name
        abs_path = raw_path.resolve()
    else:
        rel_path = raw_path.as_posix().lstrip("./")
        abs_path = (root / rel_path).resolve()

    exists = abs_path.is_file()
    lang, asset_type = detect_file_language_and_type(rel_path)
    name_lower = Path(rel_path).name.lower()
    suffix = Path(rel_path).suffix.lower()

    policy = load_repo_policy(root)
    ignore: IgnoreRules = load_ignore_rules(root)

    excluded_by_policy = policy.is_path_excluded(rel_path)
    ignored_prefixes = [
        pref
        for pref in ignore.file_prefixes
        if rel_path == pref or rel_path.startswith(pref.rstrip("/") + "/")
    ]
    ignored_lines = sorted(ln for f, ln in ignore.file_lines if f == rel_path)

    is_github_workflow = rel_path.startswith(".github/workflows/") and suffix in {".yml", ".yaml"}
    is_gitlab_ci = name_lower == ".gitlab-ci.yml"
    is_openapi_candidate = suffix in {".yml", ".yaml", ".json"} and any(
        tok in name_lower for tok in ("openapi", "swagger", "api")
    )
    is_graphql = suffix in {".graphql", ".gql"}
    is_mcp_config = "mcp" in name_lower and suffix == ".json"
    is_ai_instruction_doc = name_lower in {
        "skill.md",
        "claude.md",
        "gemini.md",
        "agents.md",
        ".cursorrules",
    } or ".agents/skills/" in rel_path

    def _scanner_entry(
        name: str,
        applies: bool,
        reason: str,
        binary: str | None = None,
    ) -> dict[str, Any]:
        bin_avail = (shutil.which(binary) is not None) if binary else None
        effective = applies
        eff_reason = reason
        if excluded_by_policy is not None:
            effective = False
            eff_reason = f"Skipped: file excluded by repo policy `{excluded_by_policy}`"
        elif ignored_prefixes:
            effective = False
            eff_reason = f"Suppressed: file matches `.sec-audit-ignore` prefix `{ignored_prefixes[0]}`"
        elif name.lower() in policy.disabled_scanners:
            effective = False
            eff_reason = f"Skipped: scanner `{name}` disabled in `{policy.policy_file}`"
        elif effective and binary and not bin_avail:
            effective = False
            eff_reason = f"Eligible ({reason}), but local binary `{binary}` is not installed"
        return {
            "scanner": name,
            "applies": effective,
            "reason": eff_reason,
            "binary": binary,
            "binary_available": bin_avail,
        }

    scanners = [
        _scanner_entry(
            "secret_regex",
            not rel_path.startswith("tests/"),
            "Non-test text file checked for hardcoded secrets/keys"
            if not rel_path.startswith("tests/")
            else "Skipped for files under `tests/`",
        ),
        _scanner_entry(
            "python_ast",
            lang == "python",
            "Python source file analyzed with built-in AST security visitor"
            if lang == "python"
            else f"Requires language=python (got {lang})",
        ),
        _scanner_entry(
            "dockerfile_analyzer",
            "dockerfile" in name_lower,
            "Dockerfile checked for root user, latest tags, secrets, and pipe-to-shell"
            if "dockerfile" in name_lower
            else "Filename does not contain `dockerfile`",
        ),
        _scanner_entry(
            "compose_analyzer",
            "compose" in name_lower and suffix in {".yml", ".yaml"},
            "Docker Compose manifest checked for privileged mode, docker.sock, host network"
            if ("compose" in name_lower and suffix in {".yml", ".yaml"})
            else "Not a Docker Compose YAML manifest",
        ),
        _scanner_entry(
            "cicd_sast",
            is_github_workflow or is_gitlab_ci,
            "CI/CD workflow checked for script injection, unpinned actions, and broad permissions"
            if (is_github_workflow or is_gitlab_ci)
            else "Not a `.github/workflows/*.yml` or `.gitlab-ci.yml` file",
        ),
        _scanner_entry(
            "api_schema_sast",
            is_openapi_candidate or is_graphql,
            "API/GraphQL schema checked for unauthenticated mutations, mass assignment, and shadow routes"
            if (is_openapi_candidate or is_graphql)
            else "Not an OpenAPI/Swagger or GraphQL schema file",
        ),
        _scanner_entry(
            "supply_chain",
            name_lower == "package.json" or name_lower in DEPENDENCY_FILENAMES,
            "Dependency manifest inspected for install hooks, SBOM, and license policy"
            if (name_lower == "package.json" or name_lower in DEPENDENCY_FILENAMES)
            else "Not a supported dependency manifest",
        ),
        _scanner_entry(
            "ai_mcp_sast",
            lang in {"python", "javascript", "typescript"} or is_mcp_config or is_ai_instruction_doc,
            "Checked for MCP tool/config risks, LLM prompt/output sinks, unsafe model loading, and hidden Unicode"
            if (lang in {"python", "javascript", "typescript"} or is_mcp_config or is_ai_instruction_doc)
            else f"Not Python/JS/TS, MCP config, or agent instruction file (got {lang})",
        ),
        _scanner_entry(
            "bandit",
            lang == "python",
            "Python SAST via local Bandit" if lang == "python" else f"Requires python (got {lang})",
            binary="bandit",
        ),
        _scanner_entry(
            "ruff",
            lang == "python",
            "Python flake8-bandit rules (`ruff --select S`)"
            if lang == "python"
            else f"Requires python (got {lang})",
            binary="ruff",
        ),
        _scanner_entry(
            "semgrep",
            True,
            (
                f"Offline OpenGrep (--taint-intrafile) with bundled Semgrep-compatible rules for language `{lang}`"
                if shutil.which("opengrep")
                else f"Offline Semgrep baseline + advanced + PQC + AI/MCP rules for language `{lang}`"
            ),
            binary="opengrep" if shutil.which("opengrep") else "semgrep",
        ),
        _scanner_entry(
            "gosec",
            lang == "go",
            "Go SAST via gosec" if lang == "go" else f"Requires go (got {lang})",
            binary="gosec",
        ),
        _scanner_entry(
            "cppcheck",
            lang in {"c", "cpp"},
            "C/C++ static analysis via cppcheck"
            if lang in {"c", "cpp"}
            else f"Requires c/cpp (got {lang})",
            binary="cppcheck",
        ),
        _scanner_entry(
            "shellcheck",
            lang == "shell",
            "Shell script linting via shellcheck"
            if lang == "shell"
            else f"Requires shell (got {lang})",
            binary="shellcheck",
        ),
        _scanner_entry(
            "gitleaks",
            True,
            "Repository-wide high-entropy and provider secret detection via gitleaks",
            binary="gitleaks",
        ),
        _scanner_entry(
            "trivy_iac",
            asset_type == "iac_file" or suffix in {".yml", ".yaml", ".json"},
            "IaC misconfiguration scanning via Trivy"
            if (asset_type == "iac_file" or suffix in {".yml", ".yaml", ".json"})
            else f"Not an IaC/config file (asset_type={asset_type})",
            binary="trivy",
        ),
        _scanner_entry(
            "checkov_iac",
            asset_type == "iac_file" or is_github_workflow,
            "IaC & workflow policy checks via Checkov"
            if (asset_type == "iac_file" or is_github_workflow)
            else f"Not an IaC/workflow file (asset_type={asset_type})",
            binary="checkov",
        ),
        _scanner_entry(
            "trivy_sca",
            asset_type == "dependency_file",
            "Dependency CVE scan via Trivy + static reachability"
            if asset_type == "dependency_file"
            else "Not a dependency manifest/lockfile",
            binary="trivy",
        ),
        _scanner_entry(
            "osv_sca",
            asset_type == "dependency_file",
            "Dependency CVE scan via OSV-Scanner + static reachability"
            if asset_type == "dependency_file"
            else "Not a dependency manifest/lockfile",
            binary="osv-scanner",
        ),
    ]

    custom_rule_decisions = []
    for rule in policy.custom_rules:
        applies, reason = rule.matches_file(rel_path)
        if excluded_by_policy is not None:
            applies = False
            reason = f"File excluded by top-level policy `exclude_paths` (`{excluded_by_policy}`)"
        custom_rule_decisions.append(
            {
                "rule_id": rule.id,
                "title": rule.title,
                "cwe_id": rule.cwe_id,
                "severity": rule.severity,
                "applies": applies,
                "reason": reason,
            }
        )

    matching_overrides = [
        {
            "path_glob": ov.path_glob,
            "cwe_id": ov.cwe_id or "*",
            "severity": ov.severity,
            "reason": ov.reason,
        }
        for ov in policy.severity_overrides
        if _glob_matches(rel_path, ov.path_glob)
    ]

    baseline_rule_ids = _parse_baseline_semgrep_rules_for_lang(lang)
    advanced_rule_ids = _parse_advanced_semgrep_rules_for_lang(lang)
    pqc_rule_ids = _parse_pqc_semgrep_rules_for_lang(lang)
    ai_rule_files = _list_ai_semgrep_rule_files(lang)

    return {
        "target_dir": str(root),
        "file_path": rel_path,
        "exists": exists,
        "language": lang,
        "asset_type": asset_type,
        "policy_file": policy.policy_file,
        "policy_parse_errors": policy.parse_errors,
        "excluded_by_policy_glob": excluded_by_policy,
        "ignore_file_effects": {
            "suppressed_by_prefixes": ignored_prefixes,
            "suppressed_lines": ignored_lines,
            "repo_wide_ignored_cwes": sorted(ignore.cwes),
            "policy_disabled_cwes": sorted(policy.disabled_cwes),
        },
        "matching_severity_overrides": matching_overrides,
        "scanners": scanners,
        "applicable_scanner_count": sum(1 for s in scanners if s["applies"]),
        "semgrep_baseline_rules_for_language": baseline_rule_ids,
        "semgrep_advanced_rules_for_language": advanced_rule_ids,
        "semgrep_pqc_rules_for_language": pqc_rule_ids,
        "semgrep_ai_rule_files_for_language": ai_rule_files[:25],
        "semgrep_ai_rule_files_total": len(ai_rule_files),
        "custom_rules": custom_rule_decisions,
    }
