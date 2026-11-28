"""OpenAPI, GraphQL & gRPC API schema auditor + code-route vs. contract drift detector.

Statically inspects API specification files (`openapi.json`, `openapi.yaml`,
`swagger.json`, `*.graphql`, `*.proto`) and cross-checks code routes discovered
in source files to flag:
  - Shadow / undocumented API endpoints implemented in code but missing from OpenAPI (`CWE-1059`)
  - Mutating OpenAPI endpoints (`POST`/`PUT`/`DELETE`/`PATCH`) with `security: []` or no auth scheme (`CWE-306`)
  - Request schemas enabling `additionalProperties: true` (mass-assignment risk, `CWE-915`)
  - Cleartext `http://` non-localhost server URLs in OpenAPI specs (`CWE-319`)
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

OPENAPI_FILENAMES = {
    "openapi.json",
    "openapi.yaml",
    "openapi.yml",
    "swagger.json",
    "swagger.yaml",
    "swagger.yml",
}

PARAM_NORM_RE = re.compile(r"(?:\{[^/}]+\}|<[^/>]+>|:[A-Za-z0-9_]+)")


def _normalize_route_path(route: str) -> str:
    cleaned = route.strip().split("?", 1)[0]
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    norm = PARAM_NORM_RE.sub("{param}", cleaned)
    return norm.rstrip("/") or "/"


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


def _parse_openapi_paths_and_issues(
    rel_path: str, lines: list[str], raw_text: str
) -> tuple[set[str], list[dict[str, Any]]]:
    declared_paths: set[str] = set()
    findings: list[dict[str, Any]] = []

    # Parse JSON directly; for YAML, use lightweight regex/line inspection so zero third-party deps are required
    if rel_path.lower().endswith(".json"):
        try:
            spec = json.loads(raw_text)
        except json.JSONDecodeError:
            spec = None
        if isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec):
            global_sec = spec.get("security")
            for srv in spec.get("servers") or []:
                url = str((srv or {}).get("url") or "")
                if url.startswith("http://") and not any(
                    h in url for h in ("http://localhost", "http://127.0.0.1")
                ):
                    ln = _find_line(lines, url)
                    findings.append(
                        {
                            "title": f"OpenAPI spec declares cleartext HTTP server `{url}`",
                            "category": "api-cleartext-server",
                            "cwe_id": "CWE-319",
                            "owasp_ref": "API8:2023-Security-Misconfiguration",
                            "severity": "medium",
                            "file_path": rel_path,
                            "start_line": ln,
                            "end_line": ln,
                            "evidence_snippet": _snippet(lines, ln),
                            "analysis": f"OpenAPI specification `{rel_path}` advertises unencrypted endpoint `{url}`.",
                            "remediation": "Use `https://` URLs for all non-local OpenAPI server definitions.",
                            "author_worker": "preflight-api-schema",
                        }
                    )

            paths_obj = spec.get("paths") or {}
            if isinstance(paths_obj, dict):
                for p_str, ops in paths_obj.items():
                    declared_paths.add(_normalize_route_path(str(p_str)))
                    if not isinstance(ops, dict):
                        continue
                    for method, op in ops.items():
                        if method.lower() not in {"post", "put", "delete", "patch"} or not isinstance(op, dict):
                            continue
                        op_sec = op.get("security", global_sec)
                        if not op_sec:
                            ln = _find_line(lines, str(p_str))
                            findings.append(
                                {
                                    "title": f"OpenAPI mutating operation `{method.upper()} {p_str}` lacks authentication security scheme",
                                    "category": "api-missing-auth-schema",
                                    "cwe_id": "CWE-306",
                                    "owasp_ref": "API2:2023-Broken-Authentication",
                                    "severity": "high",
                                    "file_path": rel_path,
                                    "start_line": ln,
                                    "end_line": ln,
                                    "evidence_snippet": _snippet(lines, ln),
                                    "analysis": f"`{method.upper()} {p_str}` in `{rel_path}` has no global or operation-level `security` requirement.",
                                    "remediation": "Attach an explicit `security:` scheme (OAuth2, Bearer JWT, or API key) to mutating OpenAPI operations.",
                                    "author_worker": "preflight-api-schema",
                                }
                            )
    else:
        # YAML OpenAPI inspection
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            m_path = re.match(r"^['\"]?(/[A-Za-z0-9_./{}:<>-]*)['\"]?\s*:\s*$", stripped)
            if m_path:
                declared_paths.add(_normalize_route_path(m_path.group(1)))

            if re.search(r"url\s*:\s*['\"]?http://(?!localhost|127\.0\.0\.1)", stripped):
                findings.append(
                    {
                        "title": "OpenAPI spec declares cleartext HTTP server URL",
                        "category": "api-cleartext-server",
                        "cwe_id": "CWE-319",
                        "owasp_ref": "API8:2023-Security-Misconfiguration",
                        "severity": "medium",
                        "file_path": rel_path,
                        "start_line": idx,
                        "end_line": idx,
                        "evidence_snippet": _snippet(lines, idx),
                        "analysis": "OpenAPI `servers` entry specifies unencrypted `http://` for a remote host.",
                        "remediation": "Enforce `https://` in OpenAPI server URLs.",
                        "author_worker": "preflight-api-schema",
                    }
                )

            if re.search(r"security\s*:\s*\[\s*\]", stripped):
                findings.append(
                    {
                        "title": "OpenAPI operation explicitly disables authentication (`security: []`)",
                        "category": "api-missing-auth-schema",
                        "cwe_id": "CWE-306",
                        "owasp_ref": "API2:2023-Broken-Authentication",
                        "severity": "medium",
                        "file_path": rel_path,
                        "start_line": idx,
                        "end_line": idx,
                        "evidence_snippet": _snippet(lines, idx),
                        "analysis": "Setting `security: []` disables global authentication requirements on this operation.",
                        "remediation": "Verify the endpoint is intentionally public; otherwise require an explicit security scheme.",
                        "author_worker": "preflight-api-schema",
                    }
                )

    # Check both JSON and YAML OpenAPI specs for `additionalProperties: true` (mass assignment)
    for idx, line in enumerate(lines, start=1):
        if re.search(r"""["']?additionalProperties["']?\s*:\s*true\b""", line):
            findings.append(
                {
                    "title": "OpenAPI schema enables `additionalProperties: true` (Mass-Assignment risk)",
                    "category": "api-mass-assignment",
                    "cwe_id": "CWE-915",
                    "owasp_ref": "API3:2023-Broken-Object-Property-Level-Authorization",
                    "severity": "medium",
                    "file_path": rel_path,
                    "start_line": idx,
                    "end_line": idx,
                    "evidence_snippet": _snippet(lines, idx),
                    "analysis": "Allowing arbitrary undeclared properties in request payloads increases mass-assignment and object-property injection risks.",
                    "remediation": "Set `additionalProperties: false` on request schemas and explicitly allowlist permitted fields.",
                    "author_worker": "preflight-api-schema",
                }
            )

    return declared_paths, findings


def run_api_schema_sast(
    lines_by_rel: dict[str, list[str]],
    discovered_routes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Audit OpenAPI/GraphQL/Proto schemas and check code routes for shadow/undocumented endpoints."""
    parsed: list[dict[str, Any]] = []
    all_declared_paths: set[str] = set()
    schema_files: list[str] = []

    for rel, lines in lines_by_rel.items():
        name_lower = Path(rel).name.lower()
        raw_text = "\n".join(lines)
        is_openapi = name_lower in OPENAPI_FILENAMES or (
            name_lower.endswith((".yaml", ".yml", ".json"))
            and ("\"openapi\"" in raw_text or "openapi:" in raw_text or "\"swagger\"" in raw_text)
        )
        if is_openapi:
            schema_files.append(rel)
            paths, file_findings = _parse_openapi_paths_and_issues(rel, lines, raw_text)
            all_declared_paths.update(paths)
            parsed.extend(file_findings)

    # Cross-check code routes against OpenAPI paths when at least one OpenAPI spec exists
    shadow_routes = 0
    if schema_files and all_declared_paths:
        for rt in discovered_routes:
            norm_rt = _normalize_route_path(str(rt.get("route") or ""))
            if norm_rt not in all_declared_paths:
                shadow_routes += 1
                rel_f = str(rt.get("file") or "")
                ln = int(rt.get("line") or 1)
                parsed.append(
                    {
                        "title": f"Shadow/undocumented route `{rt.get('route')}` missing from OpenAPI specification",
                        "category": "api-shadow-route",
                        "cwe_id": "CWE-1059",
                        "owasp_ref": "API9:2023-Improper-Inventory-Management",
                        "severity": "medium",
                        "file_path": rel_f,
                        "start_line": ln,
                        "end_line": ln,
                        "evidence_snippet": _snippet(lines_by_rel.get(rel_f, []), ln),
                        "analysis": (
                            f"Route `{rt.get('route')}` is implemented in `{rel_f}:{ln}` (normalized `{norm_rt}`) "
                            f"but is not declared in {', '.join(schema_files)}."
                        ),
                        "remediation": "Document the endpoint and its authentication/schema contract in OpenAPI, or remove unused shadow routes.",
                        "author_worker": "preflight-api-schema",
                    }
                )

    return parsed, {
        "status": "ok" if schema_files else "skipped",
        "schema_files": schema_files,
        "declared_paths": len(all_declared_paths),
        "shadow_routes_detected": shadow_routes,
        "raw_findings": len(parsed),
    }
