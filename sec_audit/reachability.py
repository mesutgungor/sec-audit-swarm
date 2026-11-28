"""Offline SCA call-graph and import reachability analyzer.

Inspects first-party source code (Python AST, JS/TS imports/requires, Go imports)
to determine whether a dependency flagged by SCA (Trivy/OSV-Scanner) is:
  - `reachable_direct`: directly imported AND invoked/referenced in first-party code
  - `imported_only`: directly imported in first-party code without matched call sites
  - `transitive_or_unused`: not directly imported in first-party non-test source files

This dramatically cuts SCA triage fatigue without running live probes.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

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

# Common PyPI distribution name -> top-level Python import module aliases
PYPI_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("PIL",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "python-jose": ("jose",),
    "python-dotenv": ("dotenv",),
    "python-dateutil": ("dateutil",),
    "psycopg2-binary": ("psycopg2",),
    "pycryptodome": ("Crypto",),
    "pycryptodomex": ("Cryptodome",),
    "pyopenssl": ("OpenSSL",),
    "attrs": ("attr", "attrs"),
    "pyjwt": ("jwt",),
    "protobuf": ("google.protobuf",),
    "google-auth": ("google.auth",),
    "flask": ("flask",),
    "werkzeug": ("werkzeug",),
    "jinja2": ("jinja2",),
    "django": ("django",),
    "sqlalchemy": ("sqlalchemy",),
    "urllib3": ("urllib3",),
    "requests": ("requests",),
    "cryptography": ("cryptography",),
    "aiohttp": ("aiohttp",),
    "aiohttp-jinja2": ("aiohttp_jinja2",),
    "aiohttp-session": ("aiohttp_session",),
    "trafaret-config": ("trafaret_config",),
}

JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[\w*{}\s,]+\s+from\s+)?|require\(\s*)["']([^"'\n]+)["']"""
)
GO_IMPORT_RE = re.compile(r"""["']([a-zA-Z0-9._/-]+/[a-zA-Z0-9._/-]+)["']""")


@dataclass
class ReachabilityEvidence:
    package: str
    status: str  # reachable_direct | imported_only | transitive_or_unused
    candidate_modules: list[str] = field(default_factory=list)
    import_sites: list[dict[str, Any]] = field(default_factory=list)
    call_sites: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "status": self.status,
            "candidate_modules": self.candidate_modules,
            "import_sites": self.import_sites[:20],
            "call_sites": self.call_sites[:20],
            "import_count": len(self.import_sites),
            "call_count": len(self.call_sites),
        }


def _candidate_module_names(package_name: str) -> list[str]:
    raw = package_name.strip()
    low = raw.lower()
    names: list[str] = []
    if low in PYPI_IMPORT_ALIASES:
        names.extend(PYPI_IMPORT_ALIASES[low])
    norm = low.replace("-", "_")
    if norm and norm not in names:
        names.append(norm)
    if raw and raw not in names:
        names.append(raw)
    if low and low not in names:
        names.append(low)
    return names


def _is_test_path(rel_path: str) -> bool:
    parts = [p.lower() for p in Path(rel_path).parts]
    fname = parts[-1] if parts else ""
    return (
        "tests" in parts
        or "test" in parts
        or "__tests__" in parts
        or fname.startswith("test_")
        or fname.endswith(("_test.py", ".spec.js", ".test.js", ".spec.ts", ".test.ts", "_test.go"))
    )


class RepoCallGraphIndex:
    """Lightweight offline import & call-site index across Python, JS/TS, and Go."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        # module_lower -> list of {file, line, symbol, alias}
        self._imports: dict[str, list[dict[str, Any]]] = {}
        # module_lower -> list of {file, line, call}
        self._calls: dict[str, list[dict[str, Any]]] = {}
        self._build_index()

    def _iter_source_files(self) -> list[Path]:
        files: list[Path] = []
        for path in sorted(self.root.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(self.root).parts
            if any(part in IGNORED_DIRS for part in rel_parts):
                continue
            rel_str = path.relative_to(self.root).as_posix()
            if _is_test_path(rel_str):
                continue
            if path.name.lower().endswith((".min.js", ".min.css")):
                continue
            files.append(path)
        return files

    def _record_import(self, mod: str, file_rel: str, line: int, symbol: str, alias: str) -> None:
        key = mod.lower()
        self._imports.setdefault(key, []).append(
            {"file": file_rel, "line": line, "symbol": symbol, "alias": alias}
        )
        top = key.split(".")[0]
        if top != key:
            self._imports.setdefault(top, []).append(
                {"file": file_rel, "line": line, "symbol": symbol, "alias": alias}
            )

    def _record_call(self, mod: str, file_rel: str, line: int, call_expr: str) -> None:
        key = mod.lower()
        self._calls.setdefault(key, []).append(
            {"file": file_rel, "line": line, "call": call_expr}
        )
        top = key.split(".")[0]
        if top != key:
            self._calls.setdefault(top, []).append(
                {"file": file_rel, "line": line, "call": call_expr}
            )

    def _index_python(self, rel_path: str, source: str) -> None:
        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            return

        # local_name -> imported_root_module
        local_bindings: dict[str, str] = {}

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mod = alias.name
                    bound = alias.asname or mod.split(".")[0]
                    local_bindings[bound] = mod
                    self._record_import(mod, rel_path, getattr(node, "lineno", 1), mod, bound)
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    continue  # relative local import
                base_mod = node.module or ""
                if not base_mod:
                    continue
                for alias in node.names:
                    sym = alias.name
                    bound = alias.asname or sym
                    if sym != "*":
                        local_bindings[bound] = base_mod
                    self._record_import(
                        base_mod, rel_path, getattr(node, "lineno", 1), f"{base_mod}.{sym}", bound
                    )

        if not local_bindings:
            return

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            lineno = getattr(node, "lineno", 1)
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in local_bindings:
                mod = local_bindings[fn.id]
                self._record_call(mod, rel_path, lineno, f"{fn.id}(...)")
            elif isinstance(fn, ast.Attribute):
                # Walk dotted chain to root ast.Name (e.g. yaml.load, urllib3.PoolManager)
                parts = [fn.attr]
                cur = fn.value
                while isinstance(cur, ast.Attribute):
                    parts.append(cur.attr)
                    cur = cur.value
                if isinstance(cur, ast.Name) and cur.id in local_bindings:
                    parts.append(cur.id)
                    expr = ".".join(reversed(parts)) + "(...)"
                    self._record_call(local_bindings[cur.id], rel_path, lineno, expr)

    def _index_js_ts(self, rel_path: str, lines: list[str]) -> None:
        imported_pkgs: list[tuple[str, str]] = []
        for idx, line in enumerate(lines, start=1):
            for match in JS_IMPORT_RE.finditer(line):
                spec = match.group(1).strip()
                if spec.startswith(".") or spec.startswith("/"):
                    continue
                pkg = spec if spec.startswith("@") else spec.split("/")[0]
                alias_match = re.search(r"""(?:const|let|var|import)\s+([A-Za-z_$][\w$]*)""", line)
                alias = alias_match.group(1) if alias_match else ""
                self._record_import(pkg, rel_path, idx, spec, alias)
                if alias:
                    imported_pkgs.append((pkg, alias))

        if not imported_pkgs:
            return
        for idx, line in enumerate(lines, start=1):
            if "import " in line or "require(" in line:
                continue
            for pkg, alias in imported_pkgs:
                if re.search(rf"""\b{re.escape(alias)}(?:\.\w+)?\s*\(""", line):
                    self._record_call(pkg, rel_path, idx, line.strip()[:120])

    def _index_go(self, rel_path: str, lines: list[str]) -> None:
        in_import = False
        pkg_aliases: list[tuple[str, str]] = []
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("import ("):
                in_import = True
                continue
            if in_import and stripped.startswith(")"):
                in_import = False
                continue
            if in_import or stripped.startswith("import "):
                m = GO_IMPORT_RE.search(stripped)
                if m:
                    mod_path = m.group(1)
                    alias = mod_path.rsplit("/", 1)[-1]
                    self._record_import(mod_path, rel_path, idx, mod_path, alias)
                    pkg_aliases.append((mod_path, alias))
            elif pkg_aliases:
                for mod_path, alias in pkg_aliases:
                    if re.search(rf"""\b{re.escape(alias)}\.\w+\s*\(""", stripped):
                        self._record_call(mod_path, rel_path, idx, stripped[:120])

    def _build_index(self) -> None:
        for path in self._iter_source_files():
            rel = path.relative_to(self.root).as_posix()
            suffix = path.suffix.lower()
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if suffix == ".py":
                self._index_python(rel, text)
            elif suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
                self._index_js_ts(rel, text.splitlines())
            elif suffix == ".go":
                self._index_go(rel, text.splitlines())

    def check_package(self, package_name: str) -> ReachabilityEvidence:
        candidates = _candidate_module_names(package_name)
        imports: list[dict[str, Any]] = []
        calls: list[dict[str, Any]] = []
        seen_imp: set[tuple[str, int, str]] = set()
        seen_call: set[tuple[str, int, str]] = set()

        for mod in candidates:
            key = mod.lower()
            for imp in self._imports.get(key, []):
                sig = (imp["file"], imp["line"], imp["symbol"])
                if sig not in seen_imp:
                    seen_imp.add(sig)
                    imports.append(imp)
            for call in self._calls.get(key, []):
                sig = (call["file"], call["line"], call["call"])
                if sig not in seen_call:
                    seen_call.add(sig)
                    calls.append(call)

        # Also support Go/scoped prefix matching (e.g. github.com/foo/bar matching github.com/foo/bar/subpkg)
        low_pkg = package_name.strip().lower()
        if "/" in low_pkg:
            for mod_key, mod_imps in self._imports.items():
                if mod_key == low_pkg or mod_key.startswith(low_pkg + "/"):
                    for imp in mod_imps:
                        sig = (imp["file"], imp["line"], imp["symbol"])
                        if sig not in seen_imp:
                            seen_imp.add(sig)
                            imports.append(imp)
            for mod_key, mod_calls in self._calls.items():
                if mod_key == low_pkg or mod_key.startswith(low_pkg + "/"):
                    for call in mod_calls:
                        sig = (call["file"], call["line"], call["call"])
                        if sig not in seen_call:
                            seen_call.add(sig)
                            calls.append(call)

        if calls:
            status = "reachable_direct"
        elif imports:
            status = "imported_only"
        else:
            status = "transitive_or_unused"

        return ReachabilityEvidence(
            package=package_name,
            status=status,
            candidate_modules=candidates,
            import_sites=imports,
            call_sites=calls,
        )
