"""Deterministic Semantic File Grouping for Multi-Agent Security Audits.

Inspired by `alibaba/open-code-review`'s context-isolated file grouping:
  - Classifies repository files into specialist security domains
  - Discovers coupling signals (same directory/module + lightweight local imports)
  - Packs related files into token-budgeted audit groups so LLM specialist agents
    inspect cohesive slices instead of unfocused full-repo dumps.
"""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sec_audit.rule_router import (
    DEPENDENCY_FILENAMES,
    IAC_SUFFIXES,
    detect_file_language_and_type,
    load_repo_policy,
)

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

SPECIALIST_DOMAINS = (
    "auth-access",
    "input-dataflow",
    "crypto-secrets",
    "container-config",
    "ai-mcp-agentic",
)

# Lightweight keyword heuristics to assign files to specialist security domains
DOMAIN_PATTERNS: dict[str, re.Pattern[str]] = {
    "auth-access": re.compile(
        r"(?i)\b(auth|login|logout|session|jwt|oauth|oidc|rbac|acl|permission|role|csrf|cookie|token|middleware|guard|bearer)\b"
    ),
    "input-dataflow": re.compile(
        r"(?i)\b(select\s+.+\s+from|execute\(|cursor\.|subprocess|os\.system|eval\(|exec\(|render_template|jinja2|pickle|yaml\.load|requests\.|urllib|aiohttp|fetch\(|router\.|app\.route|@app\.|add_route|sql|query|upload|path\.join)\b"
    ),
    "crypto-secrets": re.compile(
        r"(?i)\b(secret|password|passwd|api_key|private_key|hashlib|md5|sha1|bcrypt|argon2|hmac|fernet|cipher|aes|rsa|tls|ssl|cert|random\.|secrets\.)\b"
    ),
    "container-config": re.compile(
        r"(?i)\b(dockerfile|docker-compose|compose\.|terraform|kubernetes|helm|cors|debug\s*=|0\.0\.0\.0|privileged|pull_request_target|github\.event|nginx|gunicorn|uvicorn|settings|config)\b"
    ),
    "ai-mcp-agentic": re.compile(
        r"(?i)\b(fastmcp|mcp\.server|mcp_server|@mcp\.|mcpservers|openai|anthropic|langchain|langgraph|autogen|crewai|google\.genai|vertexai|torch\.load|transformers|trust_remote_code|allow_dangerous_code|system_prompt|autoapprove)\b"
    ),
}

JS_REL_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[\w*{}\s,]+\s+from\s+)?|require\(\s*)["'](\.[^"'\n]+)["']"""
)


@dataclass
class FileProfile:
    rel_path: str
    language: str
    asset_type: str
    line_count: int
    estimated_tokens: int
    domains: list[str]
    directory: str
    local_imports: set[str] = field(default_factory=set)


def _estimate_tokens(text: str) -> int:
    # ~4 chars per token approximation, floored to 1
    return max(1, (len(text) + 3) // 4)


def _extract_local_imports(rel_path: str, lang: str, content: str, known_files: set[str]) -> set[str]:
    """Resolve lightweight intra-repo import edges to cluster coupled files."""
    edges: set[str] = set()
    parent_dir = Path(rel_path).parent

    if lang == "python":
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return edges
        for node in ast.walk(tree):
            candidates: list[str] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    parts = alias.name.split(".")
                    candidates.append("/".join(parts) + ".py")
                    candidates.append("/".join(parts) + "/__init__.py")
            elif isinstance(node, ast.ImportFrom):
                mod = (node.module or "").replace(".", "/")
                if node.level and node.level > 0:
                    base = parent_dir
                    for _ in range(node.level - 1):
                        base = base.parent
                    prefix = (base / mod).as_posix() if mod else base.as_posix()
                    prefix = prefix.lstrip("./")
                    if prefix and prefix != ".":
                        candidates.append(f"{prefix}.py")
                        candidates.append(f"{prefix}/__init__.py")
                    for alias in node.names:
                        if alias.name != "*":
                            sub = f"{prefix}/{alias.name}" if prefix and prefix != "." else alias.name
                            candidates.append(f"{sub}.py")
                elif mod:
                    candidates.append(f"{mod}.py")
                    candidates.append(f"{mod}/__init__.py")
            for cand in candidates:
                norm = cand.lstrip("./")
                if norm in known_files and norm != rel_path:
                    edges.add(norm)

    elif lang in {"javascript", "typescript"}:
        for match in JS_REL_IMPORT_RE.finditer(content):
            spec = match.group(1)
            resolved_base = (parent_dir / spec).as_posix()
            # Normalize `../` safely inside POSIX path
            parts: list[str] = []
            for p in resolved_base.split("/"):
                if p in ("", "."):
                    continue
                if p == ".." and parts:
                    parts.pop()
                elif p != "..":
                    parts.append(p)
            base_str = "/".join(parts)
            for ext in ("", ".ts", ".tsx", ".js", ".jsx", "/index.ts", "/index.js"):
                cand = base_str + ext
                if cand in known_files and cand != rel_path:
                    edges.add(cand)
                    break

    return edges


def _classify_domains(rel_path: str, lang: str, asset_type: str, content: str) -> list[str]:
    lower_path = rel_path.lower()
    name_lower = Path(rel_path).name.lower()
    suffix = Path(rel_path).suffix.lower()
    domains: list[str] = []

    if (
        asset_type in {"iac_file", "dependency_file"}
        or "dockerfile" in name_lower
        or "compose" in name_lower
        or suffix in IAC_SUFFIXES
        or lower_path.startswith(".github/workflows/")
        or name_lower == ".gitlab-ci.yml"
    ):
        domains.append("container-config")

    if (
        ("mcp" in lower_path and suffix in {".json", ".py", ".ts", ".js"})
        or name_lower in {"skill.md", "claude.md", "gemini.md", "agents.md", ".cursorrules"}
        or ".agents/skills/" in lower_path
    ):
        domains.append("ai-mcp-agentic")

    # Content + path pattern matching (inspect up to first 64KB for speed)
    sample = f"{rel_path}\n{content[:65536]}"
    for dom, regex in DOMAIN_PATTERNS.items():
        if dom not in domains and regex.search(sample):
            domains.append(dom)

    if not domains:
        if asset_type == "config_file" or name_lower in DEPENDENCY_FILENAMES:
            domains.append("container-config")
        else:
            domains.append("input-dataflow")

    return domains


def _connected_components(nodes: list[str], adj: dict[str, set[str]]) -> list[list[str]]:
    visited: set[str] = set()
    components: list[list[str]] = []
    node_set = set(nodes)
    for n in sorted(nodes):
        if n in visited:
            continue
        comp: list[str] = []
        stack = [n]
        visited.add(n)
        while stack:
            cur = stack.pop()
            comp.append(cur)
            for nxt in sorted(adj.get(cur, set())):
                if nxt in node_set and nxt not in visited:
                    visited.add(nxt)
                    stack.append(nxt)
        components.append(sorted(comp))
    return components


def build_semantic_file_groups(
    target_dir: str | Path,
    *,
    max_tokens_per_group: int = 12000,
    max_files_per_group: int = 12,
    only_files: set[str] | None = None,
    domains_filter: set[str] | None = None,
) -> dict[str, Any]:
    """Deterministically group repo files into cohesive, token-bounded audit bundles."""
    root = Path(target_dir).resolve()
    policy = load_repo_policy(root)
    max_tokens = max(500, int(max_tokens_per_group))
    max_files = max(1, int(max_files_per_group))

    raw_contents: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(part in IGNORED_DIRS for part in rel_parts):
            continue
        rel = path.relative_to(root).as_posix()
        if only_files is not None and rel not in only_files:
            continue
        name_lower = path.name.lower()
        if path.suffix.lower() in BINARY_AND_MINIFIED_SUFFIXES or name_lower.endswith(
            (".min.js", ".min.css")
        ):
            continue
        if policy.is_path_excluded(rel) is not None:
            continue
        try:
            raw_contents[rel] = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

    known_files = set(raw_contents.keys())
    profiles: dict[str, FileProfile] = {}
    undirected_adj: dict[str, set[str]] = defaultdict(set)

    for rel, content in raw_contents.items():
        lang, asset_type = detect_file_language_and_type(rel)
        domains = _classify_domains(rel, lang, asset_type, content)
        local_imports = _extract_local_imports(rel, lang, content, known_files)
        for imp in local_imports:
            undirected_adj[rel].add(imp)
            undirected_adj[imp].add(rel)
        profiles[rel] = FileProfile(
            rel_path=rel,
            language=lang,
            asset_type=asset_type,
            line_count=len(content.splitlines()),
            estimated_tokens=_estimate_tokens(content),
            domains=domains,
            directory=Path(rel).parent.as_posix(),
            local_imports=local_imports,
        )

    active_domains = [
        d for d in SPECIALIST_DOMAINS if domains_filter is None or d in domains_filter
    ]
    groups: list[dict[str, Any]] = []
    by_domain: dict[str, list[str]] = {d: [] for d in active_domains}
    group_counter = 0

    for domain in active_domains:
        domain_files = sorted(rel for rel, prof in profiles.items() if domain in prof.domains)
        if not domain_files:
            continue

        # Step 1: Build import-coupled components within this domain
        components = _connected_components(domain_files, undirected_adj)

        # Step 2: Sort components by directory affinity, then greedily pack into token-bounded groups
        def _comp_sort_key(comp: list[str]) -> tuple[str, int, str]:
            dirs = sorted({profiles[f].directory for f in comp})
            return (dirs[0] if dirs else ".", -len(comp), comp[0])

        components.sort(key=_comp_sort_key)

        current_files: list[str] = []
        current_tokens = 0
        current_dirs: set[str] = set()
        current_import_edges: set[str] = set()

        def _flush_group() -> None:
            nonlocal group_counter, current_files, current_tokens, current_dirs, current_import_edges
            if not current_files:
                return
            group_counter += 1
            gid = f"G-{group_counter:03d}"
            dir_list = sorted(current_dirs)
            label_dir = dir_list[0] if len(dir_list) == 1 else f"{dir_list[0]} (+{len(dir_list) - 1} dirs)"
            signals: list[str] = [f"domain:{domain}", f"dirs:{','.join(dir_list[:4])}"]
            if current_import_edges:
                signals.append(f"import_edges:{len(current_import_edges)}")
            groups.append(
                {
                    "group_id": gid,
                    "domain": domain,
                    "label": f"{domain} :: {label_dir}",
                    "file_count": len(current_files),
                    "estimated_tokens": current_tokens,
                    "coupling_signals": signals,
                    "files": [
                        {
                            "path": f,
                            "language": profiles[f].language,
                            "asset_type": profiles[f].asset_type,
                            "line_count": profiles[f].line_count,
                            "estimated_tokens": profiles[f].estimated_tokens,
                        }
                        for f in current_files
                    ],
                }
            )
            by_domain[domain].append(gid)
            current_files = []
            current_tokens = 0
            current_dirs = set()
            current_import_edges = set()

        for comp in components:
            comp_tokens = sum(profiles[f].estimated_tokens for f in comp)
            # If a single component fits in a fresh group, try merging with current if directory matches & budget allows
            if len(comp) <= max_files and comp_tokens <= max_tokens:
                comp_dirs = {profiles[f].directory for f in comp}
                can_merge = (
                    bool(current_files)
                    and (len(current_files) + len(comp) <= max_files)
                    and (current_tokens + comp_tokens <= max_tokens)
                    and (bool(current_dirs & comp_dirs) or (current_tokens + comp_tokens <= max_tokens // 2))
                )
                if not can_merge and current_files:
                    _flush_group()
                for f in comp:
                    current_files.append(f)
                    current_tokens += profiles[f].estimated_tokens
                    current_dirs.add(profiles[f].directory)
                    for imp in profiles[f].local_imports:
                        if imp in comp:
                            current_import_edges.add(f"{f}->{imp}")
            else:
                # Split oversized component cleanly file-by-file within token/file limits
                if current_files:
                    _flush_group()
                for f in comp:
                    f_tok = profiles[f].estimated_tokens
                    if current_files and (
                        len(current_files) >= max_files or current_tokens + f_tok > max_tokens
                    ):
                        _flush_group()
                    current_files.append(f)
                    current_tokens += f_tok
                    current_dirs.add(profiles[f].directory)
                _flush_group()

        _flush_group()

    return {
        "target_dir": str(root),
        "total_files": len(profiles),
        "total_estimated_tokens": sum(p.estimated_tokens for p in profiles.values()),
        "max_tokens_per_group": max_tokens,
        "max_files_per_group": max_files,
        "group_count": len(groups),
        "by_domain": by_domain,
        "groups": groups,
    }


def render_domain_groups_for_prompt(grouping_plan: dict[str, Any], domain: str, max_groups: int = 8) -> str:
    """Format semantic file groups for a specialist auditor prompt."""
    group_ids = set(grouping_plan.get("by_domain", {}).get(domain, []))
    selected = [g for g in grouping_plan.get("groups", []) if g["group_id"] in group_ids][:max_groups]
    if not selected:
        return "_No domain-specific file groups matched; review the repository asset summary._"
    lines: list[str] = []
    for g in selected:
        lines.append(
            f"- **{g['group_id']}** ({g['label']} | {g['file_count']} files, ~{g['estimated_tokens']} tokens | {', '.join(g['coupling_signals'])}):"
        )
        for f in g["files"]:
            lines.append(f"  - `{f['path']}` ({f['language']}, {f['line_count']} lines)")
    return "\n".join(lines)
