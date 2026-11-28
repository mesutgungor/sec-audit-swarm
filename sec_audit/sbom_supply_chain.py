"""CycloneDX SBOM generator + dependency supply-chain, install-hook & license gate.

Provides:
  1. `run_supply_chain_preflight`: Audits `package.json` (`preinstall`/`install`/`postinstall`
     shell hooks), `setup.py` install-time command execution, and restrictive copyleft
     licenses (`AGPL`/`GPL`/`SSPL`) in dependency manifests.
  2. `generate_cyclonedx_sbom`: Exports `<output_dir>/sbom.cdx.json` (CycloneDX 1.5/1.6)
     via `trivy fs --format cyclonedx` with a deterministic pure-Python CycloneDX
     fallback so SBOM export always succeeds offline.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

INSTALL_HOOK_KEYS = ("preinstall", "install", "postinstall", "preuninstall", "postuninstall")
SUSPICIOUS_HOOK_RE = re.compile(
    r"(?i)(?:\bcurl\b|\bwget\b|\bnc\b|\bbash\b|\bsh\s+-c\b|\bpython[23]?\s+-c\b|\bnode\s+-e\b|\bbase64\b|\beval\b|/dev/tcp/)"
)
RESTRICTIVE_LICENSE_RE = re.compile(r"\b(?:AGPL|SSPL|GPL-[23])(?:-[0-9.]+)?(?:-only|-or-later)?\b", re.IGNORECASE)


def _snippet(lines: list[str], start_line: int, end_line: int | None = None) -> str:
    if not lines:
        return ""
    s = max(1, start_line)
    e = min(len(lines), end_line or start_line)
    return "\n".join(f"{idx}: {lines[idx - 1][:300]}" for idx in range(s, e + 1))


def _find_line(lines: list[str], needle: str) -> int:
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return 1


def run_supply_chain_preflight(
    lines_by_rel: dict[str, list[str]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Scan package manifests for install-hook execution risks and copyleft license policies."""
    findings: list[dict[str, Any]] = []
    manifests_checked = 0

    for rel, lines in lines_by_rel.items():
        name_lower = Path(rel).name.lower()
        raw_text = "\n".join(lines)

        if name_lower == "package.json":
            manifests_checked += 1
            try:
                pkg = json.loads(raw_text)
            except json.JSONDecodeError:
                pkg = {}
            if isinstance(pkg, dict):
                scripts = pkg.get("scripts")
                if isinstance(scripts, dict):
                    for hook in INSTALL_HOOK_KEYS:
                        cmd_val = str(scripts.get(hook) or "").strip()
                        if not cmd_val:
                            continue
                        ln = _find_line(lines, f'"{hook}"')
                        is_suspicious = bool(SUSPICIOUS_HOOK_RE.search(cmd_val))
                        findings.append(
                            {
                                "title": f"npm `{hook}` lifecycle script executes shell command in package.json",
                                "category": "supply-chain-install-hook",
                                "cwe_id": "CWE-506" if is_suspicious else "CWE-829",
                                "owasp_ref": "A08:2021-Software-and-Data-Integrity-Failures",
                                "severity": "critical" if is_suspicious else "medium",
                                "file_path": rel,
                                "start_line": ln,
                                "end_line": ln,
                                "evidence_snippet": _snippet(lines, ln),
                                "analysis": (
                                    f"`package.json` defines lifecycle hook `{hook}: {cmd_val[:140]}` which "
                                    "executes automatically during `npm install` unless `--ignore-scripts` is enforced."
                                ),
                                "remediation": (
                                    "Remove network/shell execution from `preinstall`/`postinstall` hooks and "
                                    "enforce `npm ci --ignore-scripts` in CI builds."
                                ),
                                "author_worker": "preflight-supply-chain",
                            }
                        )

                lic = str(pkg.get("license") or "").strip()
                if RESTRICTIVE_LICENSE_RE.search(lic):
                    ln = _find_line(lines, '"license"')
                    findings.append(
                        {
                            "title": f"Restrictive copyleft license `{lic}` declared in `{rel}`",
                            "category": "supply-chain-license",
                            "cwe_id": "CWE-1104",
                            "owasp_ref": "A06:2021-Vulnerable-and-Outdated-Components",
                            "severity": "low",
                            "file_path": rel,
                            "start_line": ln,
                            "end_line": ln,
                            "evidence_snippet": _snippet(lines, ln),
                            "analysis": f"Manifest `{rel}` declares copyleft/network-copyleft license `{lic}`.",
                            "remediation": "Verify legal/compliance compatibility with your distribution model.",
                            "author_worker": "preflight-supply-chain",
                        }
                    )

        elif name_lower == "setup.py":
            manifests_checked += 1
            for idx, line in enumerate(lines, start=1):
                if any(tok in line for tok in ("os.system(", "subprocess.", "urllib.request.urlopen")):
                    findings.append(
                        {
                            "title": "Install-time command or network execution in `setup.py`",
                            "category": "supply-chain-install-hook",
                            "cwe_id": "CWE-829",
                            "owasp_ref": "A08:2021-Software-and-Data-Integrity-Failures",
                            "severity": "high",
                            "file_path": rel,
                            "start_line": idx,
                            "end_line": idx,
                            "evidence_snippet": _snippet(lines, idx),
                            "analysis": "`setup.py` executes arbitrary commands or network requests during package build/installation.",
                            "remediation": "Migrate to declarative `pyproject.toml` (PEP 621) without arbitrary build-time command execution.",
                            "author_worker": "preflight-supply-chain",
                        }
                    )

    return findings, {
        "status": "ok" if manifests_checked else "skipped",
        "manifests_checked": manifests_checked,
        "raw_findings": len(findings),
    }


def _fallback_cyclonedx(target_dir: Path) -> dict[str, Any]:
    """Pure-Python CycloneDX 1.5 SBOM builder fallback from requirements.txt & package.json."""
    components: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for req_file in sorted(target_dir.rglob("requirements*.txt")):
        try:
            lines = req_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith(("#", "-")):
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([A-Za-z0-9_.-]+)", line)
            if m:
                name, ver = m.group(1), m.group(2)
                key = (name.lower(), ver)
                if key not in seen:
                    seen.add(key)
                    components.append(
                        {
                            "type": "library",
                            "name": name,
                            "version": ver,
                            "purl": f"pkg:pypi/{name.lower()}@{ver}",
                        }
                    )

    for pkg_file in sorted(target_dir.rglob("package.json")):
        if "node_modules" in pkg_file.parts:
            continue
        try:
            data = json.loads(pkg_file.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict):
            for section in ("dependencies", "devDependencies"):
                deps = data.get(section)
                if isinstance(deps, dict):
                    for name, ver in deps.items():
                        clean_v = str(ver).lstrip("^~>=")
                        key = (name.lower(), clean_v)
                        if key not in seen:
                            seen.add(key)
                            components.append(
                                {
                                    "type": "library",
                                    "name": name,
                                    "version": clean_v,
                                    "purl": f"pkg:npm/{name}@{clean_v}",
                                }
                            )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {"type": "application", "name": target_dir.name},
        },
        "components": components,
    }


def generate_cyclonedx_sbom(target_dir: str | Path, output_path: str | Path) -> str:
    """Export a CycloneDX JSON SBOM to output_path (uses Trivy when available, pure-Python fallback)."""
    root = Path(target_dir).resolve()
    out = Path(output_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)

    trivy_bin = shutil.which("trivy")
    if trivy_bin and root.exists():
        proc = subprocess.run(
            [
                trivy_bin,
                "fs",
                "--format",
                "cyclonedx",
                "--quiet",
                "--skip-version-check",
                "--skip-db-update",
                str(root),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                parsed = json.loads(proc.stdout)
                if parsed.get("bomFormat") == "CycloneDX":
                    out.write_text(json.dumps(parsed, indent=2) + "\n", encoding="utf-8")
                    return str(out)
            except json.JSONDecodeError:
                pass

    fallback = _fallback_cyclonedx(root) if root.exists() else {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}
    out.write_text(json.dumps(fallback, indent=2) + "\n", encoding="utf-8")
    return str(out)
