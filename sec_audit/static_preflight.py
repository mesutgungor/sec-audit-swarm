"""Deterministic static preflight scanner (AST + Dockerfile + Compose + Secret Hygiene + Bandit + Semgrep).

Runs offline against local source files with zero network activity by default.
Seeds the audit blackboard with file inventory, route maps, built-in AST/config
findings, and optional Bandit + Semgrep findings before LLM specialists start.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sec_audit.ai_mcp_sast import run_ai_mcp_sast
from sec_audit.api_schema_sast import run_api_schema_sast
from sec_audit.blackboard import AuditBlackboard, compute_file_sha256
from sec_audit.cicd_sast import run_cicd_sast
from sec_audit.file_grouping import build_semantic_file_groups
from sec_audit.git_diff import compute_diff_scope, load_ignore_rules
from sec_audit.polyglot_sast import (
    run_brakeman,
    run_cppcheck,
    run_gitleaks,
    run_gosec,
    run_ruff_sast,
    run_shellcheck,
)
from sec_audit.pqc_cbom import run_pqc_preflight
from sec_audit.reachability import RepoCallGraphIndex
from sec_audit.rule_router import apply_policy_to_finding, load_repo_policy, run_custom_repo_rules
from sec_audit.sbom_supply_chain import run_supply_chain_preflight

DEFAULT_SEMGREP_RULES = Path(__file__).resolve().parent / "rules" / "baseline_rules.yml"
DEFAULT_SEMGREP_ADVANCED_RULES = Path(__file__).resolve().parent / "rules" / "advanced"
DEFAULT_SEMGREP_PQC_RULES = Path(__file__).resolve().parent / "rules" / "pqc_rules.yml"
DEFAULT_SEMGREP_AI_RULES = Path(__file__).resolve().parent / "rules" / "semgrep_ai"

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".next",
    "dist",
    "build",
    "audit_state",
    ".mypy_cache",
    ".pytest_cache",
}

LANGUAGE_BY_SUFFIX = {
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

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "Hardcoded secret or API key assignment",
        "CWE-798",
        re.compile(
            r"""(?i)\b(secret_key|jwt_secret|api_key|private_key|db_password|admin_password|password)\b\s*[:=]\s*["']([^"'\n]{6,})["']"""
        ),
        "Move secrets out of source code into environment variables or a dedicated secrets manager and rotate exposed credentials.",
    ),
    (
        "Private key block committed to source",
        "CWE-321",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "Remove private key material from source control immediately, rotate the keypair, and load keys at runtime from a secret store.",
    ),
]

ROUTE_REGEXES = [
    re.compile(r"""@(?:app|bp|router)\.(?:route|get|post|put|delete|patch)\(\s*["']([^"']+)["']"""),
    re.compile(r"""(?:app|router)\.(?:add_route|route)\(\s*["'][A-Z*]+["']\s*,\s*["']([^"']+)["']"""),
    re.compile(r"""(?:app|router|web)\.(?:get|post|put|delete|patch|add_get|add_post|add_put|add_delete)\(\s*["']([^"']+)["']"""),
]

BINARY_AND_MINIFIED_SUFFIXES = {
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".pyc",
    ".so",
    ".dylib",
}

BANDIT_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}

SEMGREP_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "ERROR": "high",
    "HIGH": "high",
    "WARNING": "medium",
    "MEDIUM": "medium",
    "INFO": "low",
    "LOW": "low",
}

TRIVY_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "info",
}

CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def _infer_iac_cwe(text: str, check_type: str = "") -> str:
    low = f"{check_type} {text}".lower()
    if any(k in low for k in ("secret", "password", "credential", "token", "api_key", "private key")):
        return "CWE-798"
    if any(k in low for k in ("root", "privileged", "capability", "sudo", "escalation", "allowprivilegeescalation")):
        return "CWE-250"
    if any(k in low for k in ("public", "0.0.0.0/0", "::/0", "ingress", "allusers", "anonymous")):
        return "CWE-284"
    if any(k in low for k in ("encrypt", "kms", "ssl", "tls", "https", "plaintext", "unencrypted")):
        return "CWE-319"
    if any(k in low for k in ("iam", "wildcard", "rbac", "cluster-admin", "policy", "permission")):
        return "CWE-732"
    if any(k in low for k in ("latest", "digest", "pin", "outdated")):
        return "CWE-1104"
    if any(k in low for k in ("log", "audit", "monitor", "flow_log", "cloudtrail")):
        return "CWE-778"
    return "CWE-16"


def _infer_checkov_severity(raw_sev: Any, check_type: str, check_name: str) -> str:
    if isinstance(raw_sev, str) and raw_sev.upper() in TRIVY_SEVERITY_MAP:
        return TRIVY_SEVERITY_MAP[raw_sev.upper()]
    low = f"{check_type} {check_name}".lower()
    if "secret" in check_type.lower() or any(
        k in low for k in ("privileged", "docker.sock", "0.0.0.0/0", "public", "unauthenticated", "hardcoded")
    ):
        return "high"
    if any(k in low for k in ("root", "encrypt", "tls", "https", "wildcard", "iam", "rbac", "secret")):
        return "high"
    if any(k in low for k in ("healthcheck", "label", "tag", "description")):
        return "low"
    return "medium"


@dataclass
class PreflightResult:
    files_indexed: int = 0
    routes_found: list[dict[str, Any]] = field(default_factory=list)
    candidate_ids: list[str] = field(default_factory=list)
    external_scanners: dict[str, Any] = field(default_factory=dict)
    ignored_findings_count: int = 0
    policy_filtered_count: int = 0
    diff_filtered_count: int = 0
    diff_changed_files: list[str] = field(default_factory=list)
    coverage_units_seeded: int = 0
    resume_stats: dict[str, Any] | None = None


def _iter_repo_files(target_dir: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(target_dir.rglob("*")):
        if any(part in IGNORED_DIRS for part in path.relative_to(target_dir).parts):
            continue
        if path.is_file():
            files.append(path)
    return files


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _snippet(lines: list[str], start_line: int, end_line: int | None = None, max_line_chars: int = 300) -> str:
    if not lines:
        return ""
    s = max(1, start_line)
    e = min(len(lines), end_line or start_line)
    out: list[str] = []
    for idx in range(s, e + 1):
        text = lines[idx - 1]
        if len(text) > max_line_chars:
            text = text[:max_line_chars] + " ...[truncated]"
        out.append(f"{idx}: {text}")
    return "\n".join(out)


def _normalize_cwe(value: Any, default: str = "CWE-200") -> str:
    if isinstance(value, list) and value:
        value = value[0]
    if isinstance(value, dict) and "id" in value:
        return f"CWE-{value['id']}"
    if isinstance(value, int):
        return f"CWE-{value}"
    if isinstance(value, str):
        match = CWE_RE.search(value)
        if match:
            return match.group(0).upper()
    return default


def _normalize_str_meta(value: Any) -> str:
    if isinstance(value, list) and value:
        return str(value[0])
    if value is None:
        return ""
    return str(value)


def _to_rel_path(root: Path, raw_path: str) -> str:
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = (Path.cwd() / candidate).resolve()
    else:
        candidate = candidate.resolve()
    try:
        return candidate.relative_to(root).as_posix()
    except ValueError:
        return raw_path


def _scan_python_ast(
    rel_path: str, lines: list[str], source: str
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        lineno = getattr(node, "lineno", 1)
        end_lineno = getattr(node, "end_lineno", lineno)
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            parent = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            func_name = f"{parent}.{node.func.attr}" if parent else node.func.attr

        # 1. Raw SQL string interpolation / formatting in .execute(...)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "execute" and node.args:
            first_arg = node.args[0]
            is_dynamic_sql = isinstance(first_arg, ast.JoinedStr) or (
                isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, (ast.Add, ast.Mod))
            ) or (
                isinstance(first_arg, ast.Call)
                and isinstance(first_arg.func, ast.Attribute)
                and first_arg.func.attr == "format"
            )
            if is_dynamic_sql:
                findings.append(
                    {
                        "title": "Dynamic SQL string construction passed to execute()",
                        "category": "injection",
                        "cwe_id": "CWE-89",
                        "owasp_ref": "A03:2021-Injection",
                        "severity": "high",
                        "file_path": rel_path,
                        "start_line": lineno,
                        "end_line": end_lineno,
                        "evidence_snippet": _snippet(lines, lineno, end_lineno),
                        "analysis": "SQL statement is dynamically constructed via string interpolation/concatenation instead of bound parameters.",
                        "remediation": "Use parameterized queries (e.g., cursor.execute('SELECT ... WHERE id = ?', (value,))) rather than formatting variables directly into SQL strings.",
                        "semgrep_pattern": "$CURSOR.execute(f\"...\")",
                    }
                )

        # 2. Subprocess call with shell=True
        if func_name in {
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_output",
            "os.system",
            "os.popen",
        }:
            has_shell_true = func_name in {"os.system", "os.popen"} or any(
                kw.arg == "shell"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in node.keywords
            )
            if has_shell_true:
                findings.append(
                    {
                        "title": f"Shell command execution via {func_name}",
                        "category": "command-execution",
                        "cwe_id": "CWE-78",
                        "owasp_ref": "A03:2021-Injection",
                        "severity": "high",
                        "file_path": rel_path,
                        "start_line": lineno,
                        "end_line": end_lineno,
                        "evidence_snippet": _snippet(lines, lineno, end_lineno),
                        "analysis": "Invoking an OS shell increases command-injection risk if any argument derives from external input.",
                        "remediation": "Pass an explicit argument list to subprocess.run([...], shell=False) and validate input against a strict allowlist.",
                        "semgrep_pattern": "subprocess.run(..., shell=True, ...)",
                    }
                )

        # 3. Weak cryptographic hash functions (MD5 / SHA1)
        if func_name in {"hashlib.md5", "hashlib.sha1"}:
            findings.append(
                {
                    "title": f"Weak cryptographic hash algorithm ({func_name})",
                    "category": "cryptography",
                    "cwe_id": "CWE-328",
                    "owasp_ref": "A02:2021-Cryptographic-Failures",
                    "severity": "medium",
                    "file_path": rel_path,
                    "start_line": lineno,
                    "end_line": end_lineno,
                    "evidence_snippet": _snippet(lines, lineno, end_lineno),
                    "analysis": "MD5/SHA1 are cryptographically broken and unsuitable for password storage or security-sensitive integrity checks.",
                    "remediation": "Use Argon2id, bcrypt, or scrypt (e.g., hashlib.scrypt / werkzeug.security / argon2-cffi) for passwords, and SHA-256+ for integrity hashing.",
                    "semgrep_pattern": "hashlib.md5(...)",
                }
            )

        # 4. Unsafe dynamic evaluation / deserialization
        if func_name in {"eval", "exec", "pickle.loads", "pickle.load", "yaml.load"}:
            if func_name == "yaml.load":
                uses_safe_loader = any(
                    kw.arg == "Loader"
                    and isinstance(kw.value, (ast.Name, ast.Attribute))
                    and getattr(kw.value, "id", getattr(kw.value, "attr", "")) == "SafeLoader"
                    for kw in node.keywords
                )
                if uses_safe_loader:
                    continue
            findings.append(
                {
                    "title": f"Unsafe dynamic evaluation or deserialization ({func_name})",
                    "category": "deserialization",
                    "cwe_id": "CWE-502" if "pickle" in func_name or "yaml" in func_name else "CWE-95",
                    "owasp_ref": "A08:2021-Software-and-Data-Integrity-Failures",
                    "severity": "high",
                    "file_path": rel_path,
                    "start_line": lineno,
                    "end_line": end_lineno,
                    "evidence_snippet": _snippet(lines, lineno, end_lineno),
                    "analysis": f"{func_name} can execute arbitrary code when processing untrusted input.",
                    "remediation": "Replace with safe data parsers (json.loads, yaml.safe_load, ast.literal_eval) and avoid executing dynamic strings.",
                    "semgrep_pattern": f"{func_name}(...)",
                }
            )

        # 5. Flask/web framework debug=True
        if isinstance(node.func, ast.Attribute) and node.func.attr == "run":
            debug_true = any(
                kw.arg == "debug"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in node.keywords
            )
            if debug_true:
                findings.append(
                    {
                        "title": "Application server started with debug=True",
                        "category": "misconfiguration",
                        "cwe_id": "CWE-489",
                        "owasp_ref": "A05:2021-Security-Misconfiguration",
                        "severity": "medium",
                        "file_path": rel_path,
                        "start_line": lineno,
                        "end_line": end_lineno,
                        "evidence_snippet": _snippet(lines, lineno, end_lineno),
                        "analysis": "Enabling debug mode exposes verbose stack traces and interactive debuggers if deployed outside development.",
                        "remediation": "Disable debug mode by default (debug=False) and run behind a production WSGI/ASGI server such as gunicorn or uvicorn.",
                        "semgrep_pattern": "$APP.run(..., debug=True, ...)",
                    }
                )

    return findings


def _scan_dockerfile(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    has_non_root_user = False

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        upper = stripped.upper()

        if upper.startswith("FROM ") and (":LATEST" in upper or ":" not in stripped.split()[1]):
            findings.append(
                {
                    "title": "Unpinned container base image tag",
                    "category": "container-hardening",
                    "cwe_id": "CWE-1104",
                    "owasp_ref": "A06:2021-Vulnerable-and-Outdated-Components",
                    "severity": "low",
                    "file_path": rel_path,
                    "start_line": idx,
                    "end_line": idx,
                    "evidence_snippet": _snippet(lines, idx),
                    "analysis": "Using ':latest' or an untagged image makes builds non-reproducible and risks pulling unintended changes.",
                    "remediation": "Pin base images to an explicit version tag and immutable SHA-256 digest.",
                }
            )

        if upper.startswith("USER "):
            user_val = stripped.split(None, 1)[1].strip().lower()
            if user_val not in {"root", "0", "0:0"}:
                has_non_root_user = True
            else:
                findings.append(
                    {
                        "title": "Container explicitly configured to run as root",
                        "category": "container-hardening",
                        "cwe_id": "CWE-250",
                        "owasp_ref": "A05:2021-Security-Misconfiguration",
                        "severity": "medium",
                        "file_path": rel_path,
                        "start_line": idx,
                        "end_line": idx,
                        "evidence_snippet": _snippet(lines, idx),
                        "analysis": "Running the application process as UID 0 increases impact if the container process is compromised.",
                        "remediation": "Create a dedicated unprivileged user (e.g., appuser) and switch via `USER appuser` before CMD/ENTRYPOINT.",
                    }
                )

        if upper.startswith("ENV ") and re.search(r"(?i)(SECRET|PASSWORD|TOKEN|API_KEY)\s*=", stripped):
            findings.append(
                {
                    "title": "Sensitive secret baked into Dockerfile ENV layer",
                    "category": "secrets",
                    "cwe_id": "CWE-798",
                    "owasp_ref": "A02:2021-Cryptographic-Failures",
                    "severity": "high",
                    "file_path": rel_path,
                    "start_line": idx,
                    "end_line": idx,
                    "evidence_snippet": _snippet(lines, idx),
                    "analysis": "Secrets set via Dockerfile ENV persist in image layers and image history metadata.",
                    "remediation": "Remove secrets from Dockerfile ENV and inject them at runtime via Docker secrets or an external vault.",
                }
            )

    if not has_non_root_user and lines:
        findings.append(
            {
                "title": "Dockerfile lacks a non-root USER instruction",
                "category": "container-hardening",
                "cwe_id": "CWE-250",
                "owasp_ref": "A05:2021-Security-Misconfiguration",
                "severity": "medium",
                "file_path": rel_path,
                "start_line": 1,
                "end_line": min(len(lines), 5),
                "evidence_snippet": _snippet(lines, 1, min(len(lines), 5)),
                "analysis": "Without an explicit non-root USER instruction, containers run as root by default.",
                "remediation": "Add a dedicated non-root user and set `USER <non-root>` prior to launching the application.",
            }
        )

    return findings


def _scan_compose(rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if re.search(r"(?i)\bprivileged\s*:\s*true\b", stripped):
            findings.append(
                {
                    "title": "Docker Compose service runs in privileged mode",
                    "category": "container-hardening",
                    "cwe_id": "CWE-250",
                    "owasp_ref": "A05:2021-Security-Misconfiguration",
                    "severity": "high",
                    "file_path": rel_path,
                    "start_line": idx,
                    "end_line": idx,
                    "evidence_snippet": _snippet(lines, idx),
                    "analysis": "`privileged: true` grants near-host-level kernel capabilities to the container.",
                    "remediation": "Remove `privileged: true`, apply `cap_drop: [ALL]`, `read_only: true`, and `security_opt: [no-new-privileges:true]`.",
                }
            )
        if "/var/run/docker.sock" in stripped:
            findings.append(
                {
                    "title": "Docker socket mounted into application container",
                    "category": "container-hardening",
                    "cwe_id": "CWE-250",
                    "owasp_ref": "A05:2021-Security-Misconfiguration",
                    "severity": "critical",
                    "file_path": rel_path,
                    "start_line": idx,
                    "end_line": idx,
                    "evidence_snippet": _snippet(lines, idx),
                    "analysis": "Mounting `/var/run/docker.sock` grants effective root control over the host Docker daemon.",
                    "remediation": "Remove the Docker socket bind mount from application containers.",
                }
            )
        if re.search(r"(?i)(SECRET|PASSWORD|TOKEN|API_KEY)\s*[:=]\s*[^\s${}]+", stripped) and not stripped.startswith("#"):
            findings.append(
                {
                    "title": "Plaintext credential in Docker Compose configuration",
                    "category": "secrets",
                    "cwe_id": "CWE-798",
                    "owasp_ref": "A02:2021-Cryptographic-Failures",
                    "severity": "high",
                    "file_path": rel_path,
                    "start_line": idx,
                    "end_line": idx,
                    "evidence_snippet": _snippet(lines, idx),
                    "analysis": "Hardcoded secrets in Compose files risk accidental disclosure via source control.",
                    "remediation": "Reference environment variables (`${VAR}`) from an untracked `.env` file or Docker Compose `secrets:`.",
                }
            )
    return findings


def _run_bandit(
    root: Path, lines_by_rel: dict[str, list[str]], has_python: bool
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    binary = shutil.which("bandit")
    if not binary:
        return [], {"status": "skipped", "reason": "bandit binary not found on PATH"}
    if not has_python:
        return [], {"status": "skipped", "reason": "no Python source files indexed"}

    excludes = ",".join(sorted(IGNORED_DIRS))
    proc = subprocess.run(
        [binary, "-q", "-r", str(root), "-f", "json", "-x", excludes],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        return [], {
            "status": "error",
            "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout).strip()[:400],
        }

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], {"status": "error", "error": f"invalid JSON from bandit: {exc}"}

    parsed: list[dict[str, Any]] = []
    for item in payload.get("results", []):
        rel = _to_rel_path(root, str(item.get("filename", "")))
        line_range = item.get("line_range") or [item.get("line_number", 1)]
        start_line = int(min(line_range))
        end_line = int(max(line_range))
        snippet = _snippet(lines_by_rel.get(rel, []), start_line, end_line) or str(item.get("code", "")).strip()
        test_id = str(item.get("test_id", "BANDIT"))
        test_name = str(item.get("test_name", "static-check"))
        cwe = _normalize_cwe(item.get("issue_cwe"), default="CWE-703")
        sev = BANDIT_SEVERITY_MAP.get(str(item.get("issue_severity", "MEDIUM")).upper(), "medium")
        more_info = str(item.get("more_info", "")).strip()
        issue_text = str(item.get("issue_text", "")).strip()

        parsed.append(
            {
                "title": f"Bandit {test_id} ({test_name}): {issue_text[:100]}",
                "category": f"bandit-{test_name}",
                "cwe_id": cwe,
                "owasp_ref": "",
                "severity": sev,
                "file_path": rel,
                "start_line": start_line,
                "end_line": end_line,
                "evidence_snippet": snippet,
                "analysis": f"Detected by Bandit {test_id} (confidence: {item.get('issue_confidence', 'UNKNOWN')}): {issue_text}",
                "remediation": (
                    f"Remediate per Bandit {test_id} guidance"
                    + (f" ({more_info})." if more_info else ".")
                ),
                "author_worker": "preflight-bandit",
            }
        )

    return parsed, {"status": "ok", "binary": binary, "raw_findings": len(parsed)}


def _detect_repo_capabilities(
    indexed_entries: list[tuple[Path, str, str, str, list[str]]],
    files_by_lang: dict[str, list[str]],
) -> dict[str, bool]:
    """Inspect indexed repository files once so scanners and Semgrep packs only run when relevant."""
    langs = {lang for lang, paths in files_by_lang.items() if paths}
    has_python = "python" in langs
    has_web_taint_langs = bool(langs & {"python", "javascript", "typescript", "go"})
    has_jvm = bool(langs & {"java", "kotlin"})
    has_pqc_langs = bool(langs & {"python", "javascript", "typescript", "go", "java"})

    has_iac = False
    has_cicd = False
    has_dependencies = False
    has_mobile_ios_android = "swift" in langs
    has_ai_mcp = False

    ai_mcp_markers = (
        "FastMCP",
        "@mcp.tool",
        "@server.tool",
        "@modelcontextprotocol",
        "mcpServers",
        "tools/call",
        "MCP_PROTOCOL_VERSION",
        "openai",
        "anthropic",
        "google.genai",
        "google.generativeai",
        "langchain",
        "langgraph",
        "crewai",
        "autogen",
        "llama_index",
        "chromadb",
        "pinecone",
        "qdrant",
        "torch.load",
        "from_pretrained",
        "trust_remote_code",
        "huggingface",
        "cohere",
        "mistral",
        "ShellTool",
        "PythonREPLTool",
        "allow_dangerous_code",
    )
    ai_mcp_filenames = {
        "mcp.json",
        "mcp_config.json",
        "claude_desktop_config.json",
        ".mcp.json",
        "hooks.json",
        "skill.md",
        "agents.md",
        "claude.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
    }

    for path, rel, name_lower, lang, lines in indexed_entries:
        suf = path.suffix.lower()

        # IaC & containers
        if suf in IAC_SUFFIXES or "dockerfile" in name_lower or (
            "compose" in name_lower and suf in {".yml", ".yaml"}
        ) or name_lower in {"chart.yaml", "serverless.yml", "serverless.yaml"}:
            has_iac = True

        # CI/CD workflows
        if (
            (rel.startswith(".github/workflows/") and suf in {".yml", ".yaml"})
            or name_lower in {".gitlab-ci.yml", "jenkinsfile", "azure-pipelines.yml"}
            or rel == ".circleci/config.yml"
        ):
            has_cicd = True

        # Dependency manifests & lockfiles
        if (
            name_lower in DEPENDENCY_FILENAMES
            or (name_lower.startswith("requirements") and suf == ".txt")
            or name_lower in {"uv.lock", "Pipfile", "pipfile", "pipfile.lock"}
            or suf in {".csproj", ".gemspec"}
        ):
            has_dependencies = True

        # Mobile (iOS / Android) manifests & files
        if suf in {".swift", ".plist"} or name_lower in {
            "androidmanifest.xml",
            "network_security_config.xml",
            "podfile",
            "package.swift",
        }:
            has_mobile_ios_android = True

        # AI / MCP config or instruction files
        if name_lower in ai_mcp_filenames:
            has_ai_mcp = True

        # Content-level detection (only scan when a relevant flag is not yet True)
        if not has_iac and suf in {".yml", ".yaml", ".json"}:
            head_text = "\n".join(lines[:60])
            if ("apiVersion:" in head_text and "kind:" in head_text) or "AWSTemplateFormatVersion" in head_text:
                has_iac = True

        if not has_mobile_ios_android and lang in {"java", "kotlin"}:
            body_head = "\n".join(lines[:120])
            if any(tok in body_head for tok in ("import android.", "import androidx.", "WebView", "PendingIntent", "MODE_WORLD_READABLE")):
                has_mobile_ios_android = True

        if not has_ai_mcp and suf in {".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".java", ".json", ".yml", ".yaml"}:
            sample_text = "\n".join(lines[:200])
            if any(marker in sample_text for marker in ai_mcp_markers):
                has_ai_mcp = True

    return {
        "has_python": has_python,
        "has_web_taint_langs": has_web_taint_langs,
        "has_jvm": has_jvm,
        "has_pqc_langs": has_pqc_langs,
        "has_iac": has_iac,
        "has_cicd": has_cicd,
        "has_dependencies": has_dependencies,
        "has_mobile_ios_android": has_mobile_ios_android,
        "has_ai_mcp": has_ai_mcp,
    }


def _select_semgrep_configs(
    repo_caps: dict[str, bool] | None,
) -> tuple[list[str], dict[str, str]]:
    """Select only the Semgrep rule packs relevant to the repository's detected stack."""
    selected: list[str] = []
    skipped: dict[str, str] = {}

    if DEFAULT_SEMGREP_RULES.exists():
        selected.append(str(DEFAULT_SEMGREP_RULES))

    if repo_caps is None:
        if DEFAULT_SEMGREP_ADVANCED_RULES.exists():
            selected.append(str(DEFAULT_SEMGREP_ADVANCED_RULES))
        if DEFAULT_SEMGREP_PQC_RULES.exists():
            selected.append(str(DEFAULT_SEMGREP_PQC_RULES))
        if DEFAULT_SEMGREP_AI_RULES.exists():
            selected.append(str(DEFAULT_SEMGREP_AI_RULES))
        return selected, skipped

    pack_rules: list[tuple[Path, bool, str]] = [
        (
            DEFAULT_SEMGREP_ADVANCED_RULES / "taint_injection_ssrf.yml",
            repo_caps.get("has_web_taint_langs", False),
            "no Python/JS/TS/Go files indexed",
        ),
        (
            DEFAULT_SEMGREP_ADVANCED_RULES / "auth_jwt_crypto.yml",
            repo_caps.get("has_web_taint_langs", False),
            "no Python/JS/TS/Go files indexed",
        ),
        (
            DEFAULT_SEMGREP_ADVANCED_RULES / "cloud_k8s_cicd.yml",
            repo_caps.get("has_iac", False) or repo_caps.get("has_cicd", False),
            "no IaC, container, Kubernetes, or CI/CD files indexed",
        ),
        (
            DEFAULT_SEMGREP_ADVANCED_RULES / "mobile_ios_android.yml",
            repo_caps.get("has_mobile_ios_android", False),
            "no iOS (Swift/Info.plist) or Android files detected",
        ),
        (
            DEFAULT_SEMGREP_ADVANCED_RULES / "jvm_java_kotlin.yml",
            repo_caps.get("has_jvm", False),
            "no Java or Kotlin files indexed",
        ),
        (
            DEFAULT_SEMGREP_ADVANCED_RULES / "mcp_agentic_rugpull.yml",
            repo_caps.get("has_ai_mcp", False),
            "no AI, LLM, or MCP components detected",
        ),
        (
            DEFAULT_SEMGREP_PQC_RULES,
            repo_caps.get("has_pqc_langs", False),
            "no PQC-scanned source languages indexed",
        ),
        (
            DEFAULT_SEMGREP_AI_RULES,
            repo_caps.get("has_ai_mcp", False),
            "no AI, LLM, or MCP components detected",
        ),
    ]

    for path, should_run, skip_reason in pack_rules:
        if not path.exists():
            continue
        if should_run:
            selected.append(str(path))
        else:
            skipped[path.name] = skip_reason

    return selected, skipped


def _resolve_grep_sast_engine(sast_engine: str = "auto") -> tuple[str | None, str | None]:
    """Resolve OpenGrep (preferred for LGPL-2.1 + --taint-intrafile) or Semgrep on PATH."""
    mode = (sast_engine or "auto").lower().strip()
    if mode not in {"auto", "opengrep", "semgrep"}:
        raise ValueError(f"Invalid sast_engine '{sast_engine}'. Expected 'auto', 'opengrep', or 'semgrep'.")
    if mode in {"auto", "opengrep"}:
        og = shutil.which("opengrep")
        if og:
            return "opengrep", og
        if mode == "opengrep":
            return None, None
    if mode in {"auto", "semgrep"}:
        sg = shutil.which("semgrep")
        if sg:
            return "semgrep", sg
    return None, None


def _extract_trace_line(node: Any) -> int | None:
    if isinstance(node, dict):
        if isinstance(node.get("start"), dict) and "line" in node["start"]:
            return int(node["start"]["line"])
        if isinstance(node.get("location"), dict):
            return _extract_trace_line(node["location"])
    if isinstance(node, list):
        for elem in node:
            ln = _extract_trace_line(elem)
            if ln is not None:
                return ln
    return None


def _format_dataflow_trace(extra: dict[str, Any]) -> str:
    """Format OpenGrep/Semgrep intrafile taint dataflow_trace into a compact 1-line summary."""
    trace = extra.get("dataflow_trace")
    if not isinstance(trace, dict):
        return ""
    parts: list[str] = []
    src_line = _extract_trace_line(trace.get("taint_source"))
    if src_line is not None:
        parts.append(f"source L{src_line}")
    inter = trace.get("intermediate_vars")
    if isinstance(inter, list):
        for var in inter[:4]:
            if isinstance(var, dict):
                vname = str(var.get("content") or "").strip()
                vline = _extract_trace_line(var)
                if vname and vline is not None:
                    parts.append(f"{vname} (L{vline})")
                elif vline is not None:
                    parts.append(f"L{vline}")
    sink_line = _extract_trace_line(trace.get("taint_sink"))
    if sink_line is not None:
        parts.append(f"sink L{sink_line}")
    if not parts:
        return ""
    return f" [Intrafile taint trace: {' -> '.join(parts)}]"


def _run_semgrep(
    root: Path,
    lines_by_rel: dict[str, list[str]],
    configs: list[str] | None = None,
    repo_caps: dict[str, bool] | None = None,
    sast_engine: str = "auto",
    taint_intrafile: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    engine, binary = _resolve_grep_sast_engine(sast_engine)
    if not engine or not binary:
        wanted = sast_engine if sast_engine in {"opengrep", "semgrep"} else "opengrep/semgrep"
        return [], {"status": "skipped", "reason": f"{wanted} binary not found on PATH"}

    effective_configs = list(configs) if configs else []
    skipped_configs: dict[str, str] = {}
    if not effective_configs:
        effective_configs, skipped_configs = _select_semgrep_configs(repo_caps)
        if not effective_configs:
            return [], {"status": "skipped", "reason": "no Semgrep/OpenGrep rule config available"}

    def _build_cmd(use_intrafile: bool) -> list[str]:
        if engine == "opengrep":
            cmd = [binary, "scan"]
            if use_intrafile:
                cmd.append("--taint-intrafile")
            cmd.extend(["--quiet", "--json", "--no-git-ignore", "--exclude", "*.min.js", "--exclude", "*.min.css"])
        else:
            cmd = [binary, "--metrics=off", "--quiet", "--json", "--no-git-ignore", "--exclude", "*.min.js", "--exclude", "*.min.css"]
        for ignored in sorted(IGNORED_DIRS):
            cmd.extend(["--exclude", ignored])
        for cfg in effective_configs:
            cmd.extend(["--config", cfg])
        cmd.append(str(root))
        return cmd

    intrafile_active = engine == "opengrep" and bool(taint_intrafile)
    proc = subprocess.run(
        _build_cmd(intrafile_active),
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    # Graceful fallback if an older OpenGrep binary doesn't recognize --taint-intrafile
    if (
        intrafile_active
        and proc.returncode not in (0, 1)
        and any(tok in (proc.stderr or "").lower() for tok in ("taint-intrafile", "unrecognized", "unknown option"))
    ):
        intrafile_active = False
        proc = subprocess.run(
            _build_cmd(False),
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )

    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        return [], {
            "status": "error",
            "engine": engine,
            "taint_intrafile": intrafile_active,
            "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout).strip()[:400],
        }

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], {"status": "error", "engine": engine, "error": f"invalid JSON from {engine}: {exc}"}

    engine_label = "OpenGrep" if engine == "opengrep" else "Semgrep"
    author_worker = "preflight-opengrep" if engine == "opengrep" else "preflight-semgrep"

    parsed: list[dict[str, Any]] = []
    for item in payload.get("results", []):
        rel = _to_rel_path(root, str(item.get("path", "")))
        start_line = int(item.get("start", {}).get("line", 1))
        end_line = int(item.get("end", {}).get("line", start_line))
        extra = item.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}

        # Semgrep OSS omits `extra.lines` when unauthenticated ("requires login"); read directly from disk.
        snippet = _snippet(lines_by_rel.get(rel, []), start_line, end_line)
        if not snippet:
            raw_lines = str(extra.get("lines", "")).strip()
            snippet = "" if raw_lines.lower() == "requires login" else raw_lines

        check_id = str(item.get("check_id", f"{engine}-rule"))
        short_rule = check_id.rsplit(".", 1)[-1]
        msg = str(extra.get("message", short_rule)).strip()
        cwe = _normalize_cwe(meta.get("cwe"), default="CWE-703")
        owasp = _normalize_str_meta(meta.get("owasp"))
        category = _normalize_str_meta(meta.get("category")) or f"{engine}-sast"
        sev = SEMGREP_SEVERITY_MAP.get(str(extra.get("severity", "WARNING")).upper(), "medium")
        remediation = (
            _normalize_str_meta(meta.get("remediation"))
            or f"Review and remediate the static pattern flagged by {engine_label} rule `{short_rule}`."
        )
        trace_note = _format_dataflow_trace(extra)
        finding_kind = "hardening_note" if category == "pqc-readiness" else "vulnerability"

        parsed.append(
            {
                "title": f"{engine_label} ({short_rule}): {msg[:100]}",
                "category": category,
                "cwe_id": cwe,
                "owasp_ref": owasp,
                "severity": sev,
                "finding_kind": finding_kind,
                "file_path": rel,
                "start_line": start_line,
                "end_line": end_line,
                "evidence_snippet": snippet or f"{rel}:{start_line}",
                "analysis": f"Flagged statically by {engine_label} rule `{check_id}`: {msg}{trace_note}",
                "remediation": remediation,
                "author_worker": author_worker,
            }
        )

    return parsed, {
        "status": "ok",
        "engine": engine,
        "taint_intrafile": intrafile_active,
        "binary": binary,
        "configs": effective_configs,
        "selected_configs": [Path(c).name for c in effective_configs],
        "skipped_configs": skipped_configs,
        "raw_findings": len(parsed),
    }


def _run_trivy_iac(
    root: Path, lines_by_rel: dict[str, list[str]], has_iac: bool = True
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not has_iac:
        return [], {"status": "skipped", "reason": "no IaC, container, or Kubernetes files indexed"}
    binary = shutil.which("trivy")
    if not binary:
        return [], {"status": "skipped", "reason": "trivy binary not found on PATH"}

    cmd = [
        binary,
        "fs",
        "--scanners",
        "misconfig,secret",
        "--quiet",
        "--format",
        "json",
        "--skip-version-check",
    ]
    for ignored in sorted(IGNORED_DIRS):
        cmd.extend(["--skip-dirs", ignored])
    cmd.append(str(root))

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        return [], {
            "status": "error",
            "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout).strip()[:400],
        }

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], {"status": "error", "error": f"invalid JSON from trivy: {exc}"}

    parsed: list[dict[str, Any]] = []
    for res in payload.get("Results") or []:
        rel = _to_rel_path(root, str(root / str(res.get("Target", ""))))
        target_type = str(res.get("Type", "iac"))

        for m in res.get("Misconfigurations") or []:
            if str(m.get("Status", "FAIL")).upper() != "FAIL":
                continue
            cause = m.get("CauseMetadata") or {}
            start_line = max(1, int(cause.get("StartLine") or 1))
            end_line = max(start_line, int(cause.get("EndLine") or start_line))
            snippet = _snippet(lines_by_rel.get(rel, []), start_line, end_line)
            if not snippet:
                code_lines = (cause.get("Code") or {}).get("Lines") or []
                snippet = "\n".join(
                    f"{ln.get('Number', start_line)}: {ln.get('Content', '')}"
                    for ln in code_lines
                )
            rule_id = str(m.get("ID", "TRIVY-IAC"))
            title_text = str(m.get("Title") or m.get("Message") or rule_id).strip()
            msg = str(m.get("Message") or m.get("Description") or title_text).strip()
            resolution = str(m.get("Resolution") or "").strip()
            primary_url = str(m.get("PrimaryURL") or "").strip()
            sev = TRIVY_SEVERITY_MAP.get(str(m.get("Severity", "MEDIUM")).upper(), "medium")
            cwe = _infer_iac_cwe(f"{rule_id} {title_text} {msg}", target_type)

            parsed.append(
                {
                    "title": f"Trivy {rule_id} ({target_type}): {title_text[:100]}",
                    "category": f"iac-{target_type}",
                    "cwe_id": cwe,
                    "owasp_ref": "A05:2021-Security-Misconfiguration",
                    "severity": sev,
                    "file_path": rel,
                    "start_line": start_line,
                    "end_line": end_line,
                    "evidence_snippet": snippet or f"{rel}:{start_line}",
                    "analysis": f"Trivy IaC check {rule_id}: {msg}",
                    "remediation": (
                        resolution
                        + (f" Reference: {primary_url}" if primary_url else "")
                    ).strip()
                    or f"Remediate per Trivy check {rule_id} ({primary_url}).",
                    "author_worker": "preflight-trivy-iac",
                }
            )

        for s in res.get("Secrets") or []:
            start_line = max(1, int(s.get("StartLine") or 1))
            end_line = max(start_line, int(s.get("EndLine") or start_line))
            rule_id = str(s.get("RuleID", "TRIVY-SECRET"))
            title_text = str(s.get("Title") or rule_id).strip()
            sev = TRIVY_SEVERITY_MAP.get(str(s.get("Severity", "HIGH")).upper(), "high")
            snippet = _snippet(lines_by_rel.get(rel, []), start_line, end_line) or str(s.get("Match", "")).strip()
            parsed.append(
                {
                    "title": f"Trivy Secret ({rule_id}): {title_text[:100]}",
                    "category": "secrets",
                    "cwe_id": "CWE-798",
                    "owasp_ref": "A02:2021-Cryptographic-Failures",
                    "severity": sev,
                    "file_path": rel,
                    "start_line": start_line,
                    "end_line": end_line,
                    "evidence_snippet": snippet or f"{rel}:{start_line}",
                    "analysis": f"Trivy secret scanner detected {title_text} ({s.get('Category', 'Secret')}).",
                    "remediation": "Remove the exposed secret from source/IaC, rotate it immediately, and inject it at runtime via a secrets manager.",
                    "author_worker": "preflight-trivy-iac",
                }
            )

    return parsed, {"status": "ok", "binary": binary, "raw_findings": len(parsed)}


def _run_checkov_iac(
    root: Path, lines_by_rel: dict[str, list[str]], has_iac_or_cicd: bool = True
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not has_iac_or_cicd:
        return [], {"status": "skipped", "reason": "no IaC, container, Kubernetes, or CI workflow files indexed"}
    binary = shutil.which("checkov")
    if not binary:
        return [], {"status": "skipped", "reason": "checkov binary not found on PATH"}

    cmd = [
        binary,
        "-d",
        str(root),
        "-o",
        "json",
        "--quiet",
        "--compact",
        "--soft-fail",
        "--skip-download",
    ]
    for ignored in sorted(IGNORED_DIRS):
        cmd.extend(["--skip-path", ignored])

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        return [], {
            "status": "error",
            "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout).strip()[:400],
        }

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], {"status": "error", "error": f"invalid JSON from checkov: {exc}"}

    reports = payload if isinstance(payload, list) else ([payload] if isinstance(payload, dict) else [])
    parsed: list[dict[str, Any]] = []
    frameworks_seen: list[str] = []

    for rep in reports:
        if not isinstance(rep, dict):
            continue
        check_type = str(rep.get("check_type") or "iac")
        failed = (rep.get("results") or {}).get("failed_checks") or []
        if failed:
            frameworks_seen.append(check_type)

        for item in failed:
            abs_or_rel = str(item.get("file_abs_path") or item.get("file_path") or "")
            rel = _to_rel_path(root, abs_or_rel.lstrip("/") if not abs_or_rel.startswith(str(root)) else abs_or_rel)
            line_range = item.get("file_line_range") or [1, 1]
            start_line = max(1, int(min(line_range)))
            end_line = max(start_line, int(max(line_range)))
            snippet = _snippet(lines_by_rel.get(rel, []), start_line, end_line)

            check_id = str(item.get("check_id") or "CHECKOV")
            check_name = str(item.get("check_name") or check_id).strip()
            resource = str(item.get("resource") or "").strip()
            guideline = str(item.get("guideline") or "").strip()
            sev = _infer_checkov_severity(item.get("severity"), check_type, check_name)
            cwe = _infer_iac_cwe(f"{check_id} {check_name} {resource}", check_type)
            owasp = (
                "A02:2021-Cryptographic-Failures"
                if cwe in {"CWE-798", "CWE-319"}
                else "A05:2021-Security-Misconfiguration"
            )

            parsed.append(
                {
                    "title": f"Checkov {check_id} ({check_type}): {check_name[:100]}",
                    "category": f"iac-{check_type}",
                    "cwe_id": cwe,
                    "owasp_ref": owasp,
                    "severity": sev,
                    "file_path": rel,
                    "start_line": start_line,
                    "end_line": end_line,
                    "evidence_snippet": snippet or f"{rel}:{start_line}",
                    "analysis": f"Checkov {check_id} failed on resource `{resource or rel}` ({check_type}): {check_name}.",
                    "remediation": (
                        f"Harden `{resource or rel}` to satisfy Checkov {check_id}: {check_name}."
                        + (f" Reference: {guideline}" if guideline else "")
                    ),
                    "author_worker": "preflight-checkov-iac",
                }
            )

    return parsed, {
        "status": "ok",
        "binary": binary,
        "frameworks": sorted(set(frameworks_seen)),
        "raw_findings": len(parsed),
    }


def _cvss_to_severity(score_val: Any, default: str = "medium") -> str:
    try:
        score = float(score_val)
    except (TypeError, ValueError):
        return default
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def _find_package_line(lines: list[str], pkg_name: str) -> int:
    if not lines or not pkg_name:
        return 1
    norm = re.escape(pkg_name.strip()).replace(r"\-", "[-_]").replace("_", "[-_]")
    pat = re.compile(rf"(?i)(?:^|[\s\"'/]){norm}(?:$|[\s\"'=<>!~;@,:(\[])")
    for idx, line in enumerate(lines, start=1):
        if pat.search(line):
            return idx
    return 1


def _format_reachability_note(reach: dict[str, Any]) -> str:
    status = reach.get("status", "unknown")
    imp_n = reach.get("import_count", 0)
    call_n = reach.get("call_count", 0)
    if status == "reachable_direct":
        sample = ", ".join(
            f"{c['file']}:{c['line']} ({c['call']})" for c in reach.get("call_sites", [])[:3]
        )
        return f"[Reachability: reachable_direct — {imp_n} import(s), {call_n} call site(s): {sample}]"
    if status == "imported_only":
        sample = ", ".join(
            f"{i['file']}:{i['line']} ({i['symbol']})" for i in reach.get("import_sites", [])[:3]
        )
        return f"[Reachability: imported_only — {imp_n} import(s), 0 matched call sites: {sample}]"
    return "[Reachability: transitive_or_unused — not directly imported in first-party source]"


def _run_trivy_sca(
    root: Path,
    lines_by_rel: dict[str, list[str]],
    call_graph: RepoCallGraphIndex | None = None,
    has_dependencies: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not has_dependencies:
        return [], {"status": "skipped", "reason": "no dependency manifests or lockfiles indexed"}
    binary = shutil.which("trivy")
    if not binary:
        return [], {"status": "skipped", "reason": "trivy binary not found on PATH"}

    base_cmd = [
        binary,
        "fs",
        "--scanners",
        "vuln",
        "--quiet",
        "--format",
        "json",
        "--skip-version-check",
    ]
    for ignored in sorted(IGNORED_DIRS):
        base_cmd.extend(["--skip-dirs", ignored])

    # Prefer cached local DB for speed/offline operation; fall back to downloading DB if absent.
    proc = subprocess.run(
        [*base_cmd, "--skip-db-update", str(root)],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        proc = subprocess.run(
            [*base_cmd, str(root)],
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )

    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        return [], {
            "status": "error",
            "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout).strip()[:400],
        }

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], {"status": "error", "error": f"invalid JSON from trivy vuln: {exc}"}

    parsed: list[dict[str, Any]] = []
    targets_scanned: list[str] = []
    reach_counts = {"reachable_direct": 0, "imported_only": 0, "transitive_or_unused": 0}

    for res in payload.get("Results") or []:
        rel = _to_rel_path(root, str(root / str(res.get("Target", ""))))
        targets_scanned.append(rel)
        pkg_lines = lines_by_rel.get(rel, [])

        for v in res.get("Vulnerabilities") or []:
            vuln_id = str(v.get("VulnerabilityID") or "TRIVY-CVE").strip()
            pkg_name = str(v.get("PkgName") or "unknown").strip()
            installed = str(v.get("InstalledVersion") or "").strip()
            fixed = str(v.get("FixedVersion") or "").strip()
            title_text = str(v.get("Title") or vuln_id).strip()
            desc = str(v.get("Description") or title_text).strip()
            primary_url = str(v.get("PrimaryURL") or "").strip()
            sev = TRIVY_SEVERITY_MAP.get(str(v.get("Severity") or "MEDIUM").upper(), "medium")
            cwe = _normalize_cwe(v.get("CweIDs"), default="CWE-1395")
            line_no = _find_package_line(pkg_lines, pkg_name)
            snippet = _snippet(pkg_lines, line_no) or f"{pkg_name}=={installed}"

            reach_dict: dict[str, Any] = {}
            reach_note = ""
            if call_graph is not None:
                reach_dict = call_graph.check_package(pkg_name).to_dict()
                reach_counts[reach_dict["status"]] = reach_counts.get(reach_dict["status"], 0) + 1
                reach_note = " " + _format_reachability_note(reach_dict)

            remediation = (
                f"Upgrade `{pkg_name}` from `{installed}` to `{fixed}` or later."
                if fixed
                else f"Review advisory {vuln_id} for `{pkg_name}` (`{installed}`) and upgrade or apply vendor mitigations."
            )
            if primary_url:
                remediation += f" Reference: {primary_url}"

            parsed.append(
                {
                    "title": f"Vulnerable dependency {pkg_name}@{installed} ({vuln_id}): {title_text[:90]}",
                    "category": f"sca-{vuln_id.lower()}",
                    "cwe_id": cwe,
                    "owasp_ref": "A06:2021-Vulnerable-and-Outdated-Components",
                    "severity": sev,
                    "file_path": rel,
                    "start_line": line_no,
                    "end_line": line_no,
                    "evidence_snippet": snippet,
                    "analysis": f"Trivy SCA matched {vuln_id} on `{pkg_name}@{installed}` in `{rel}`: {desc[:300]}{reach_note}",
                    "remediation": remediation,
                    "author_worker": "preflight-trivy-sca",
                    "reachability": reach_dict,
                }
            )

    return parsed, {
        "status": "ok",
        "binary": binary,
        "targets_scanned": sorted(set(targets_scanned)),
        "raw_findings": len(parsed),
        "reachability_summary": reach_counts,
    }


def _run_osv_sca(
    root: Path,
    lines_by_rel: dict[str, list[str]],
    call_graph: RepoCallGraphIndex | None = None,
    has_dependencies: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not has_dependencies:
        return [], {"status": "skipped", "reason": "no dependency manifests or lockfiles indexed"}
    binary = shutil.which("osv-scanner")
    if not binary:
        return [], {"status": "skipped", "reason": "osv-scanner binary not found on PATH"}

    cmd = [binary, "scan", "source", "--format", "json", "-r", str(root)]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    # osv-scanner exit codes: 0 = clean, 1 = vulns found, 128 = no packages/lockfiles found
    if proc.returncode == 128:
        return [], {"status": "ok", "binary": binary, "raw_findings": 0, "note": "no supported lockfiles found"}
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        return [], {
            "status": "error",
            "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout).strip()[:400],
        }

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], {"status": "error", "error": f"invalid JSON from osv-scanner: {exc}"}

    parsed: list[dict[str, Any]] = []
    sources_scanned: list[str] = []
    reach_counts = {"reachable_direct": 0, "imported_only": 0, "transitive_or_unused": 0}

    for res in payload.get("results") or []:
        source_path = str((res.get("source") or {}).get("path") or "")
        rel = _to_rel_path(root, source_path) if source_path else ""
        if rel:
            sources_scanned.append(rel)
        pkg_lines = lines_by_rel.get(rel, [])

        for pkg_entry in res.get("packages") or []:
            pkg = pkg_entry.get("package") or {}
            pkg_name = str(pkg.get("name") or "unknown").strip()
            installed = str(pkg.get("version") or "").strip()
            ecosystem = str(pkg.get("ecosystem") or "").strip()
            vulns_by_id = {
                str(v.get("id")): v for v in (pkg_entry.get("vulnerabilities") or []) if v.get("id")
            }
            groups = pkg_entry.get("groups") or []
            if not groups and vulns_by_id:
                groups = [{"ids": [vid], "aliases": [vid], "max_severity": ""} for vid in vulns_by_id]

            line_no = _find_package_line(pkg_lines, pkg_name)
            snippet = _snippet(pkg_lines, line_no) or f"{pkg_name}=={installed}"
            reach_dict = call_graph.check_package(pkg_name).to_dict() if call_graph is not None else {}
            reach_note = (" " + _format_reachability_note(reach_dict)) if reach_dict else ""

            for grp in groups:
                if reach_dict:
                    reach_counts[reach_dict["status"]] = reach_counts.get(reach_dict["status"], 0) + 1
                ids = [str(x) for x in (grp.get("ids") or [])]
                aliases = [str(x) for x in (grp.get("aliases") or [])]
                all_ids = aliases + ids
                cve_id = next((x for x in all_ids if x.upper().startswith("CVE-")), None)
                canonical_id = cve_id or (ids[0] if ids else "OSV-ADVISORY")

                primary_vuln = next((vulns_by_id[i] for i in ids if i in vulns_by_id), {})
                summary = str(primary_vuln.get("summary") or primary_vuln.get("details") or canonical_id).strip()
                db_spec = primary_vuln.get("database_specific") or {}
                cwe = _normalize_cwe(db_spec.get("cwe_ids"), default="CWE-1395")

                sev = _cvss_to_severity(grp.get("max_severity"), default="")
                if not sev:
                    sev = TRIVY_SEVERITY_MAP.get(str(db_spec.get("severity") or "MEDIUM").upper(), "medium")

                fixed_versions: list[str] = []
                for aff in primary_vuln.get("affected") or []:
                    for rng in aff.get("ranges") or []:
                        for ev in rng.get("events") or []:
                            if ev.get("fixed"):
                                fixed_versions.append(str(ev["fixed"]))
                fixed_str = ", ".join(sorted(set(fixed_versions)))

                remediation = (
                    f"Upgrade `{pkg_name}` ({ecosystem}) from `{installed}` to fixed version `{fixed_str}`."
                    if fixed_str
                    else f"Review OSV advisory `{canonical_id}` for `{pkg_name}@{installed}` and upgrade or replace the dependency."
                )

                parsed.append(
                    {
                        "title": f"Vulnerable dependency {pkg_name}@{installed} ({canonical_id}): {summary[:90]}",
                        "category": f"sca-{canonical_id.lower()}",
                        "cwe_id": cwe,
                        "owasp_ref": "A06:2021-Vulnerable-and-Outdated-Components",
                        "severity": sev,
                        "file_path": rel or "dependencies",
                        "start_line": line_no,
                        "end_line": line_no,
                        "evidence_snippet": snippet,
                        "analysis": (
                            f"OSV-Scanner matched {canonical_id} (aliases: {', '.join(sorted(set(all_ids))[:4])}) "
                            f"on `{pkg_name}@{installed}` ({ecosystem}): {summary[:260]}{reach_note}"
                        ),
                        "remediation": remediation,
                        "author_worker": "preflight-osv-sca",
                        "reachability": reach_dict,
                    }
                )

    return parsed, {
        "status": "ok",
        "binary": binary,
        "sources_scanned": sorted(set(sources_scanned)),
        "raw_findings": len(parsed),
        "reachability_summary": reach_counts,
    }


def run_static_preflight(
    board: AuditBlackboard,
    run_id: str,
    target_dir: str | Path,
    *,
    enable_external_scanners: bool = True,
    enable_iac_scanners: bool = True,
    enable_sca_scanners: bool = True,
    semgrep_configs: list[str] | None = None,
    sast_engine: str = "auto",
    taint_intrafile: bool = True,
    since_ref: str | None = None,
    resume_from: str | None = None,
) -> PreflightResult:
    """Index repository assets, seed coverage ledger, and record deterministic candidate static findings."""
    root = Path(target_dir).resolve()
    result = PreflightResult()
    lines_by_rel: dict[str, list[str]] = {}
    hashes_by_rel: dict[str, str] = {}
    files_by_lang: dict[str, list[Path]] = {}
    has_python = False
    ignore_rules = load_ignore_rules(root)
    repo_policy = load_repo_policy(root)
    diff_scope = compute_diff_scope(root, since_ref) if since_ref else None
    if diff_scope is not None:
        result.diff_changed_files = sorted(diff_scope.changed_files.keys())

    # Pass 1: Index all repository files (with SHA-256 digests) and routes first
    indexed_entries: list[tuple[Path, str, str, str, list[str]]] = []
    for path in _iter_repo_files(root):
        rel = path.relative_to(root).as_posix()
        name_lower = path.name.lower()
        if path.suffix.lower() in BINARY_AND_MINIFIED_SUFFIXES or name_lower.endswith((".min.js", ".min.css")):
            continue
        lang = LANGUAGE_BY_SUFFIX.get(path.suffix.lower(), "dockerfile" if "dockerfile" in name_lower else "text")
        lines = _read_lines(path)
        sha256 = compute_file_sha256(path)
        lines_by_rel[rel] = lines
        hashes_by_rel[rel] = sha256
        files_by_lang.setdefault(lang, []).append(path)
        if lang == "python":
            has_python = True

        asset_type = "source_file"
        if name_lower in DEPENDENCY_FILENAMES:
            asset_type = "dependency_file"
        elif path.suffix.lower() in IAC_SUFFIXES or "dockerfile" in name_lower or "compose" in name_lower:
            asset_type = "iac_file"
        elif path.suffix.lower() in {".yml", ".yaml", ".toml", ".json"}:
            asset_type = "config_file"

        board.upsert_asset(
            run_id=run_id,
            asset_type=asset_type,
            path=rel,
            language=lang,
            discovered_by="static-preflight",
            metadata={"line_count": len(lines), "sha256": sha256},
        )
        result.files_indexed += 1
        indexed_entries.append((path, rel, name_lower, lang, lines))

        # Extract static web routes
        for idx, line in enumerate(lines, start=1):
            for route_re in ROUTE_REGEXES:
                match = route_re.search(line)
                if match:
                    route_path = match.group(1)
                    route_info = {"route": route_path, "file": rel, "line": idx}
                    result.routes_found.append(route_info)
                    board.upsert_asset(
                        run_id=run_id,
                        asset_type="route",
                        path=f"{route_path} ({rel}:{idx})",
                        language=lang,
                        discovered_by="static-preflight",
                        metadata=route_info,
                    )

    # Seed Coverage Ledger from semantic file groups + discovered routes
    grouping_plan = build_semantic_file_groups(root)
    for grp in grouping_plan.get("groups", []):
        grp_files = [f["path"] for f in grp.get("files", [])]
        grp_hashes = {fp: hashes_by_rel.get(fp, "") for fp in grp_files}
        board.upsert_coverage_unit(
            run_id,
            grp["group_id"],
            unit_type="file_group",
            domain=grp["domain"],
            label=grp["label"],
            files=grp_files,
            file_hashes=grp_hashes,
            status="pending",
        )
        result.coverage_units_seeded += 1

    for r_idx, r_info in enumerate(result.routes_found, start=1):
        r_file = str(r_info["file"])
        board.upsert_coverage_unit(
            run_id,
            f"R-{r_idx:03d}",
            unit_type="route",
            domain="auth-access",
            label=f"Route {r_info['route']} ({r_file}:{r_info['line']})",
            files=[r_file],
            file_hashes={r_file: hashes_by_rel.get(r_file, "")},
            status="pending",
        )
        result.coverage_units_seeded += 1

    # Additive resume: carry forward unchanged coverage units and finalized findings BEFORE new candidates
    if resume_from:
        result.resume_stats = board.resume_from_run(run_id, resume_from, root)

    def _submit_candidate(item: dict[str, Any]) -> bool:
        adjusted, policy_reason = apply_policy_to_finding(item, repo_policy)
        if adjusted is None:
            result.policy_filtered_count += 1
            return False
        item = adjusted
        f_path = str(item.get("file_path") or "")
        s_line = int(item.get("start_line") or 1)
        e_line = int(item.get("end_line") or s_line)
        cwe = str(item.get("cwe_id") or "CWE-200")
        if ignore_rules.is_ignored(file_path=f_path, start_line=s_line, cwe_id=cwe):
            result.ignored_findings_count += 1
            return False
        if diff_scope is not None and not diff_scope.includes_finding(f_path, s_line, e_line):
            result.diff_filtered_count += 1
            return False
        fid, created = board.add_finding(run_id, **item)
        if created:
            result.candidate_ids.append(fid)
        return created

    # Pass 2: Built-in secret hygiene + AST/Dockerfile/Compose analyzers
    for path, rel, name_lower, lang, lines in indexed_entries:
        # Secret regex hygiene pass on non-test text files
        if not rel.startswith("tests/"):
            for idx, line in enumerate(lines, start=1):
                for title, cwe, pattern, remediation in SECRET_PATTERNS:
                    if pattern.search(line):
                        _submit_candidate(
                            {
                                "title": title,
                                "category": "secrets",
                                "cwe_id": cwe,
                                "owasp_ref": "A02:2021-Cryptographic-Failures",
                                "severity": "high",
                                "file_path": rel,
                                "start_line": idx,
                                "end_line": idx,
                                "evidence_snippet": _snippet(lines, idx),
                                "analysis": "Potential hardcoded credential or cryptographic key detected statically.",
                                "remediation": remediation,
                                "author_worker": "static-preflight",
                            }
                        )

        # Language / config specific built-in static analyzers
        raw_findings: list[dict[str, Any]] = []
        if lang == "python":
            raw_findings.extend(_scan_python_ast(rel, lines, "\n".join(lines)))
        elif "dockerfile" in name_lower:
            raw_findings.extend(_scan_dockerfile(rel, lines))
        elif "compose" in name_lower and path.suffix.lower() in {".yml", ".yaml"}:
            raw_findings.extend(_scan_compose(rel, lines))

        for item in raw_findings:
            _submit_candidate({"author_worker": "static-preflight", **item})

    # Always run lightweight built-in CI/CD, OpenAPI/Schema, Supply-Chain, PQC/CBOM, and Custom Repo Policy checks
    for builtin_name, builtin_runner in (
        ("cicd_sast", lambda: run_cicd_sast(root, lines_by_rel)),
        ("api_schema_sast", lambda: run_api_schema_sast(lines_by_rel, result.routes_found)),
        ("supply_chain", lambda: run_supply_chain_preflight(lines_by_rel)),
        ("pqc_cbom", lambda: run_pqc_preflight(root, lines_by_rel)),
        ("custom_repo_rules", lambda: run_custom_repo_rules(root, lines_by_rel, repo_policy)),
    ):
        if builtin_name in repo_policy.disabled_scanners:
            result.external_scanners[builtin_name] = {"status": "disabled_by_policy"}
            continue
        b_findings, b_meta = builtin_runner()
        b_added = 0
        for item in b_findings:
            if _submit_candidate(item):
                b_added += 1
        b_meta["new_candidates_added"] = b_added
        result.external_scanners[builtin_name] = b_meta

    # Analyze detected repository capabilities so scanners & Semgrep packs only activate when relevant
    repo_caps = _detect_repo_capabilities(indexed_entries, files_by_lang)

    # Optional local SAST, IaC & SCA scanners (Bandit, Ruff, Semgrep, Gosec, Cppcheck, ShellCheck, Gitleaks, Brakeman, Trivy, Checkov, OSV-Scanner)
    if enable_external_scanners:
        scanners: list[tuple[str, Any]] = [
            (
                "ai_mcp_sast",
                (lambda: run_ai_mcp_sast(root, lines_by_rel))
                if repo_caps["has_ai_mcp"]
                else (lambda: ([], {"status": "skipped", "reason": "no AI, LLM, or MCP components detected"})),
            ),
            ("bandit", lambda: _run_bandit(root, lines_by_rel, has_python)),
            ("ruff", lambda: run_ruff_sast(root, lines_by_rel, files_by_lang, IGNORED_DIRS)),
            (
                "semgrep",
                lambda: _run_semgrep(
                    root,
                    lines_by_rel,
                    semgrep_configs,
                    repo_caps=repo_caps,
                    sast_engine=sast_engine,
                    taint_intrafile=taint_intrafile,
                ),
            ),
            ("gosec", lambda: run_gosec(root, lines_by_rel, files_by_lang, IGNORED_DIRS)),
            ("cppcheck", lambda: run_cppcheck(root, lines_by_rel, files_by_lang, IGNORED_DIRS)),
            ("shellcheck", lambda: run_shellcheck(root, lines_by_rel, files_by_lang, IGNORED_DIRS)),
            ("gitleaks", lambda: run_gitleaks(root, lines_by_rel, files_by_lang, IGNORED_DIRS)),
            ("brakeman", lambda: run_brakeman(root, lines_by_rel, files_by_lang, IGNORED_DIRS)),
        ]
        if enable_iac_scanners:
            scanners.extend(
                [
                    ("trivy_iac", lambda: _run_trivy_iac(root, lines_by_rel, has_iac=repo_caps["has_iac"])),
                    (
                        "checkov_iac",
                        lambda: _run_checkov_iac(
                            root,
                            lines_by_rel,
                            has_iac_or_cicd=repo_caps["has_iac"] or repo_caps["has_cicd"],
                        ),
                    ),
                ]
            )
        else:
            result.external_scanners["trivy_iac"] = {"status": "disabled"}
            result.external_scanners["checkov_iac"] = {"status": "disabled"}

        if enable_sca_scanners:
            call_graph = RepoCallGraphIndex(root) if repo_caps["has_dependencies"] else None
            scanners.extend(
                [
                    (
                        "trivy_sca",
                        lambda: _run_trivy_sca(
                            root, lines_by_rel, call_graph, has_dependencies=repo_caps["has_dependencies"]
                        ),
                    ),
                    (
                        "osv_sca",
                        lambda: _run_osv_sca(
                            root, lines_by_rel, call_graph, has_dependencies=repo_caps["has_dependencies"]
                        ),
                    ),
                ]
            )
        else:
            result.external_scanners["trivy_sca"] = {"status": "disabled"}
            result.external_scanners["osv_sca"] = {"status": "disabled"}

        for scanner_name, runner in scanners:
            if scanner_name.lower() in repo_policy.disabled_scanners or (
                scanner_name == "semgrep" and "opengrep" in repo_policy.disabled_scanners and sast_engine == "opengrep"
            ):
                result.external_scanners[scanner_name] = {"status": "disabled_by_policy"}
                continue
            scanner_findings, scanner_meta = runner()
            added_for_scanner = 0
            for item in scanner_findings:
                if _submit_candidate(item):
                    added_for_scanner += 1
            scanner_meta["new_candidates_added"] = added_for_scanner
            result.external_scanners[scanner_name] = scanner_meta
    else:
        for name in (
            "ai_mcp_sast",
            "bandit",
            "ruff",
            "semgrep",
            "gosec",
            "cppcheck",
            "shellcheck",
            "gitleaks",
            "brakeman",
            "trivy_iac",
            "checkov_iac",
            "trivy_sca",
            "osv_sca",
        ):
            result.external_scanners[name] = {"status": "disabled"}

    # Seed standard specialist audit tasks in the blackboard
    specialist_tasks = [
        ("T-01", "auth-access", "Audit authentication, session/JWT handling, and authorization boundaries"),
        ("T-02", "input-dataflow", "Trace untrusted inputs to SQL, shell, template, file, and outbound request sinks"),
        ("T-03", "crypto-secrets", "Review secret management, password hashing, cryptographic primitives, and sensitive logging"),
        ("T-04", "container-config", "Harden Dockerfiles, Compose manifests, IaC, CORS/security headers, and runtime configs"),
        ("T-05", "ai-mcp-agentic", "Audit MCP servers, tool schemas, LLM SDK usage, agentic permissions, and ML model loading"),
        ("T-06", "static-verification", "Independently verify or reject every candidate finding against source code"),
    ]
    for tid, domain, title in specialist_tasks:
        board.upsert_task(run_id, tid, domain, title, status="pending")

    return result
