"""Dedicated native open-source SAST adapters across multiple programming languages.

Auto-detects installed binaries on PATH and runs strictly offline static checks
when matching source files are present in the target repository:
  - Python: `ruff` (Bandit-compatible `S*` security rules)
  - Go: `gosec`
  - C / C++: `cppcheck` (XML parsed with Python stdlib)
  - Shell / Bash: `shellcheck`
  - All Languages (Secrets): `gitleaks`
  - Ruby / Rails (optional): `brakeman` (auto-runs if installed on PATH)
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

C_CPP_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
SHELL_SUFFIXES = {".sh", ".bash", ".ksh"}

RUFF_CWE_HINTS: dict[str, tuple[str, str]] = {
    "S102": ("CWE-95", "high"),       # exec-builtin
    "S104": ("CWE-668", "medium"),    # hardcoded-bind-all-interfaces
    "S105": ("CWE-798", "high"),      # hardcoded-password-string
    "S106": ("CWE-798", "high"),      # hardcoded-password-func-arg
    "S107": ("CWE-798", "high"),      # hardcoded-password-default
    "S108": ("CWE-377", "medium"),    # hardcoded-temp-file
    "S113": ("CWE-400", "low"),       # request-without-timeout
    "S201": ("CWE-489", "medium"),    # flask-debug-true
    "S301": ("CWE-502", "high"),      # suspicious-pickle-usage
    "S307": ("CWE-95", "high"),       # suspicious-eval-usage
    "S311": ("CWE-338", "medium"),    # suspicious-non-cryptographic-random-usage
    "S324": ("CWE-328", "medium"),    # hashlib-insecure-hash-function
    "S501": ("CWE-295", "high"),      # request-with-no-cert-validation
    "S506": ("CWE-502", "high"),      # unsafe-yaml-load
    "S602": ("CWE-78", "high"),       # subprocess-popen-with-shell-equals-true
    "S603": ("CWE-78", "low"),        # subprocess-without-shell-equals-true
    "S605": ("CWE-78", "high"),       # start-process-with-a-shell
    "S608": ("CWE-89", "high"),       # hardcoded-sql-expression
    "S701": ("CWE-79", "high"),       # jinja2-autoescape-false
}

SEVERITY_NORM = {
    "CRITICAL": "critical",
    "ERROR": "high",
    "HIGH": "high",
    "WARNING": "medium",
    "MEDIUM": "medium",
    "PORTABILITY": "low",
    "STYLE": "info",
    "INFO": "low",
    "LOW": "low",
}


def _to_rel_path(root: Path, raw_path: str) -> str:
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = (root / candidate).resolve()
    else:
        candidate = candidate.resolve()
    try:
        return candidate.relative_to(root).as_posix()
    except ValueError:
        return raw_path


def _snippet(lines: list[str], start_line: int, end_line: int | None = None, max_chars: int = 300) -> str:
    if not lines:
        return ""
    s = max(1, start_line)
    e = min(len(lines), end_line or start_line)
    out: list[str] = []
    for idx in range(s, e + 1):
        txt = lines[idx - 1]
        if len(txt) > max_chars:
            txt = txt[:max_chars] + " ...[truncated]"
        out.append(f"{idx}: {txt}")
    return "\n".join(out)


def _redact_secret(val: str) -> str:
    s = val.strip()
    if len(s) <= 8:
        return "***"
    return f"{s[:4]}...{s[-4:]}"


def run_ruff_sast(
    root: Path,
    lines_by_rel: dict[str, list[str]],
    files_by_lang: dict[str, list[Path]],
    ignored_dirs: set[str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    binary = shutil.which("ruff")
    if not binary:
        return [], {"status": "skipped", "reason": "ruff binary not found on PATH"}
    if not files_by_lang.get("python"):
        return [], {"status": "skipped", "reason": "no Python files indexed"}

    cmd = [
        binary,
        "check",
        "--select",
        "S",
        "--output-format",
        "json",
        "--no-cache",
        "--exclude",
        ",".join(sorted(ignored_dirs)),
        str(root),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        return [], {
            "status": "error",
            "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout).strip()[:400],
        }

    try:
        items = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], {"status": "error", "error": f"invalid JSON from ruff: {exc}"}

    parsed: list[dict[str, Any]] = []
    for item in items:
        code = str(item.get("code") or "S000")
        # Skip noisy assert-used (S101) outside production security impact
        if code == "S101":
            continue
        rel = _to_rel_path(root, str(item.get("filename") or ""))
        start_line = max(1, int((item.get("location") or {}).get("row") or 1))
        end_line = max(start_line, int((item.get("end_location") or {}).get("row") or start_line))
        msg = str(item.get("message") or code).strip()
        name = str(item.get("name") or "security-rule").strip()
        url = str(item.get("url") or "").strip()
        cwe, sev = RUFF_CWE_HINTS.get(code, ("CWE-703", "medium"))
        snippet = _snippet(lines_by_rel.get(rel, []), start_line, end_line) or f"{rel}:{start_line}"

        parsed.append(
            {
                "title": f"Ruff {code} ({name}): {msg[:95]}",
                "category": f"ruff-{code.lower()}",
                "cwe_id": cwe,
                "owasp_ref": "",
                "severity": sev,
                "file_path": rel,
                "start_line": start_line,
                "end_line": end_line,
                "evidence_snippet": snippet,
                "analysis": f"Ruff security check {code} (`{name}`): {msg}",
                "remediation": (
                    f"Remediate per Ruff rule {code} (`{name}`)"
                    + (f": {url}" if url else ".")
                ),
                "author_worker": "preflight-ruff",
            }
        )

    return parsed, {"status": "ok", "binary": binary, "raw_findings": len(parsed)}


def run_gosec(
    root: Path,
    lines_by_rel: dict[str, list[str]],
    files_by_lang: dict[str, list[Path]],
    ignored_dirs: set[str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    binary = shutil.which("gosec")
    if not binary:
        return [], {"status": "skipped", "reason": "gosec binary not found on PATH"}
    go_files = files_by_lang.get("go") or []
    if not go_files:
        return [], {"status": "skipped", "reason": "no Go files indexed"}

    # Locate Go module roots (or fallback to repo root)
    go_mod_dirs = sorted(
        {
            p.parent
            for p in root.rglob("go.mod")
            if not any(part in ignored_dirs for part in p.relative_to(root).parts)
        }
    )
    scan_dirs = go_mod_dirs or [root]

    parsed: list[dict[str, Any]] = []
    errors: list[str] = []

    for mod_dir in scan_dirs:
        proc = subprocess.run(
            [binary, "-fmt=json", "-quiet", "./..."],
            cwd=str(mod_dir),
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        if proc.returncode not in (0, 1) or not proc.stdout.strip():
            errors.append((proc.stderr or proc.stdout).strip()[:200])
            continue
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            errors.append(f"invalid JSON from gosec: {exc}")
            continue

        for issue in payload.get("Issues") or []:
            rel = _to_rel_path(root, str(issue.get("file") or ""))
            raw_line = str(issue.get("line") or "1")
            line_nums = [int(x) for x in re.findall(r"\d+", raw_line)] or [1]
            start_line = max(1, min(line_nums))
            end_line = max(start_line, max(line_nums))
            rule_id = str(issue.get("rule_id") or "GOSEC")
            details = str(issue.get("details") or rule_id).strip()
            cwe_obj = issue.get("cwe") or {}
            cwe_id = f"CWE-{cwe_obj['id']}" if isinstance(cwe_obj, dict) and cwe_obj.get("id") else "CWE-703"
            cwe_url = str(cwe_obj.get("url") or "") if isinstance(cwe_obj, dict) else ""
            sev = SEVERITY_NORM.get(str(issue.get("severity") or "MEDIUM").upper(), "medium")
            snippet = _snippet(lines_by_rel.get(rel, []), start_line, end_line) or str(issue.get("code") or "").strip()

            parsed.append(
                {
                    "title": f"Gosec {rule_id}: {details[:100]}",
                    "category": f"gosec-{rule_id.lower()}",
                    "cwe_id": cwe_id,
                    "owasp_ref": "",
                    "severity": sev,
                    "file_path": rel,
                    "start_line": start_line,
                    "end_line": end_line,
                    "evidence_snippet": snippet or f"{rel}:{start_line}",
                    "analysis": f"Gosec {rule_id} (confidence: {issue.get('confidence', 'UNKNOWN')}): {details}",
                    "remediation": (
                        f"Harden Go code per Gosec {rule_id} ({cwe_id})"
                        + (f": {cwe_url}" if cwe_url else ".")
                    ),
                    "author_worker": "preflight-gosec",
                }
            )

    if not parsed and errors:
        return [], {"status": "error", "binary": binary, "error": "; ".join(errors)[:400]}
    return parsed, {"status": "ok", "binary": binary, "modules_scanned": len(scan_dirs), "raw_findings": len(parsed)}


def run_cppcheck(
    root: Path,
    lines_by_rel: dict[str, list[str]],
    files_by_lang: dict[str, list[Path]],
    ignored_dirs: set[str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    binary = shutil.which("cppcheck")
    if not binary:
        return [], {"status": "skipped", "reason": "cppcheck binary not found on PATH"}
    c_files = (files_by_lang.get("c") or []) + (files_by_lang.get("cpp") or [])
    if not c_files:
        return [], {"status": "skipped", "reason": "no C/C++ files indexed"}

    cmd = [
        binary,
        "--enable=warning,portability",
        "--xml",
        "--quiet",
        *[str(p) for p in c_files],
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
    xml_text = proc.stderr.strip() or proc.stdout.strip()
    if proc.returncode not in (0, 1) or not xml_text:
        return [], {
            "status": "error",
            "returncode": proc.returncode,
            "error": xml_text[:400] or "empty cppcheck output",
        }

    try:
        xml_root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return [], {"status": "error", "error": f"invalid XML from cppcheck: {exc}"}

    parsed: list[dict[str, Any]] = []
    for err in xml_root.findall("./errors/error"):
        err_id = str(err.attrib.get("id") or "cppcheck")
        if err_id in {"missingIncludeSystem", "missingInclude", "unmatchedSuppression"}:
            continue
        sev_raw = str(err.attrib.get("severity") or "warning").upper()
        sev = SEVERITY_NORM.get(sev_raw, "medium")
        msg = str(err.attrib.get("msg") or err_id).strip()
        verbose = str(err.attrib.get("verbose") or msg).strip()
        cwe_num = err.attrib.get("cwe")
        cwe_id = f"CWE-{cwe_num}" if cwe_num else "CWE-119"

        loc = err.find("location")
        if loc is None:
            continue
        rel = _to_rel_path(root, str(loc.attrib.get("file") or ""))
        start_line = max(1, int(loc.attrib.get("line") or 1))
        snippet = _snippet(lines_by_rel.get(rel, []), start_line) or f"{rel}:{start_line}"

        parsed.append(
            {
                "title": f"Cppcheck ({err_id}): {msg[:100]}",
                "category": f"cppcheck-{err_id.lower()}",
                "cwe_id": cwe_id,
                "owasp_ref": "",
                "severity": sev,
                "file_path": rel,
                "start_line": start_line,
                "end_line": start_line,
                "evidence_snippet": snippet,
                "analysis": f"Cppcheck `{err_id}` ({sev_raw}): {verbose}",
                "remediation": f"Resolve C/C++ safety issue `{err_id}` ({cwe_id}) with bounds checking, safe memory lifecycle handling, or explicit validation.",
                "author_worker": "preflight-cppcheck",
            }
        )

    return parsed, {"status": "ok", "binary": binary, "files_scanned": len(c_files), "raw_findings": len(parsed)}


def run_shellcheck(
    root: Path,
    lines_by_rel: dict[str, list[str]],
    files_by_lang: dict[str, list[Path]],
    ignored_dirs: set[str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    binary = shutil.which("shellcheck")
    if not binary:
        return [], {"status": "skipped", "reason": "shellcheck binary not found on PATH"}
    sh_files = files_by_lang.get("shell") or []
    if not sh_files:
        return [], {"status": "skipped", "reason": "no shell script files indexed"}

    proc = subprocess.run(
        [binary, "-f", "json", *[str(p) for p in sh_files]],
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
        items = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], {"status": "error", "error": f"invalid JSON from shellcheck: {exc}"}

    parsed: list[dict[str, Any]] = []
    for item in items:
        level = str(item.get("level") or "info").lower()
        # Keep security-relevant errors and warnings; skip pure style/info chatter
        if level not in {"error", "warning"}:
            continue
        code = f"SC{item.get('code', '0000')}"
        rel = _to_rel_path(root, str(item.get("file") or ""))
        start_line = max(1, int(item.get("line") or 1))
        end_line = max(start_line, int(item.get("endLine") or start_line))
        msg = str(item.get("message") or code).strip()
        sev = "medium" if level == "error" else "low"
        snippet = _snippet(lines_by_rel.get(rel, []), start_line, end_line) or f"{rel}:{start_line}"

        parsed.append(
            {
                "title": f"ShellCheck {code}: {msg[:100]}",
                "category": f"shellcheck-{code.lower()}",
                "cwe_id": "CWE-78",
                "owasp_ref": "A03:2021-Injection",
                "severity": sev,
                "file_path": rel,
                "start_line": start_line,
                "end_line": end_line,
                "evidence_snippet": snippet,
                "analysis": f"ShellCheck {code} ({level}): {msg}",
                "remediation": f"Fix shell script safety defect per https://www.shellcheck.net/wiki/{code}.",
                "author_worker": "preflight-shellcheck",
            }
        )

    return parsed, {"status": "ok", "binary": binary, "files_scanned": len(sh_files), "raw_findings": len(parsed)}


def run_gitleaks(
    root: Path,
    lines_by_rel: dict[str, list[str]],
    files_by_lang: dict[str, list[Path]],
    ignored_dirs: set[str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    binary = shutil.which("gitleaks")
    if not binary:
        return [], {"status": "skipped", "reason": "gitleaks binary not found on PATH"}

    proc = subprocess.run(
        [binary, "dir", "--report-format", "json", "--report-path", "-", "--no-banner", str(root)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode == 0 and not proc.stdout.strip():
        return [], {"status": "ok", "binary": binary, "raw_findings": 0}
    if proc.returncode not in (0, 1):
        return [], {
            "status": "error",
            "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout).strip()[:400],
        }

    raw_out = proc.stdout.strip() or "[]"
    try:
        items = json.loads(raw_out)
    except json.JSONDecodeError as exc:
        return [], {"status": "error", "error": f"invalid JSON from gitleaks: {exc}"}

    parsed: list[dict[str, Any]] = []
    for item in items or []:
        rel = _to_rel_path(root, str(item.get("File") or ""))
        if any(part in ignored_dirs for part in Path(rel).parts):
            continue
        start_line = max(1, int(item.get("StartLine") or 1))
        end_line = max(start_line, int(item.get("EndLine") or start_line))
        rule_id = str(item.get("RuleID") or "secret")
        desc = str(item.get("Description") or rule_id).strip()
        secret_val = str(item.get("Secret") or "")
        redacted = _redact_secret(secret_val) if secret_val else "[redacted]"
        # Mask raw secret inside stored snippet
        raw_snip = _snippet(lines_by_rel.get(rel, []), start_line, end_line)
        if secret_val and secret_val in raw_snip:
            raw_snip = raw_snip.replace(secret_val, redacted)

        parsed.append(
            {
                "title": f"Gitleaks ({rule_id}): Potential hardcoded secret detected",
                "category": "secrets",
                "cwe_id": "CWE-798",
                "owasp_ref": "A02:2021-Cryptographic-Failures",
                "severity": "high",
                "file_path": rel,
                "start_line": start_line,
                "end_line": end_line,
                "evidence_snippet": raw_snip or f"{rel}:{start_line} ({redacted})",
                "analysis": f"Gitleaks rule `{rule_id}` matched potential credential `{redacted}`: {desc}",
                "remediation": "Revoke/rotate the exposed credential immediately, remove it from source/history, and inject secrets via a secrets manager or runtime environment.",
                "author_worker": "preflight-gitleaks",
            }
        )

    return parsed, {"status": "ok", "binary": binary, "raw_findings": len(parsed)}


def run_brakeman(
    root: Path,
    lines_by_rel: dict[str, list[str]],
    files_by_lang: dict[str, list[Path]],
    ignored_dirs: set[str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    binary = shutil.which("brakeman")
    if not binary:
        return [], {"status": "skipped", "reason": "brakeman binary not found on PATH"}
    if not (files_by_lang.get("ruby") and (root / "app" / "controllers").is_dir()):
        return [], {"status": "skipped", "reason": "no Ruby on Rails application detected"}

    proc = subprocess.run(
        [binary, "-q", "-f", "json", "--no-exit-on-warn", "--no-exit-on-error", str(root)],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if not proc.stdout.strip():
        return [], {"status": "error", "returncode": proc.returncode, "error": proc.stderr.strip()[:400]}

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], {"status": "error", "error": f"invalid JSON from brakeman: {exc}"}

    parsed: list[dict[str, Any]] = []
    for w in payload.get("warnings") or []:
        rel = _to_rel_path(root, str(w.get("file") or ""))
        start_line = max(1, int(w.get("line") or 1))
        wtype = str(w.get("warning_type") or "Brakeman").strip()
        msg = str(w.get("message") or wtype).strip()
        conf = str(w.get("confidence") or "Medium").upper()
        sev = "high" if conf == "HIGH" else ("medium" if conf == "MEDIUM" else "low")
        link = str(w.get("link") or "").strip()
        snippet = _snippet(lines_by_rel.get(rel, []), start_line) or str(w.get("code") or "").strip()

        parsed.append(
            {
                "title": f"Brakeman ({wtype}): {msg[:95]}",
                "category": f"brakeman-{wtype.lower().replace(' ', '-')}",
                "cwe_id": "CWE-703",
                "owasp_ref": "",
                "severity": sev,
                "file_path": rel,
                "start_line": start_line,
                "end_line": start_line,
                "evidence_snippet": snippet or f"{rel}:{start_line}",
                "analysis": f"Brakeman `{wtype}` (confidence: {conf}): {msg}",
                "remediation": f"Remediate Rails security warning `{wtype}`" + (f" ({link})." if link else "."),
                "author_worker": "preflight-brakeman",
            }
        )

    return parsed, {"status": "ok", "binary": binary, "raw_findings": len(parsed)}
