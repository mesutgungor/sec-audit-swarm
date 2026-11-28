# Domain Playbook: `input-dataflow` (Injection, Traversal, SSRF & Deserialization)

Strictly defensive, read-only source audit checklist. Trace untrusted inputs from source (HTTP params, headers, bodies, filenames, webhooks, DB-stored user content) to sink.

## Primary Vulnerability Classes (`finding_kind: "vulnerability"`)
1. **SQL / NoSQL Injection (`CWE-89`, `CWE-943`):** Untrusted values interpolated into queries via f-strings, `%`, `.format()`, string concatenation, or unvalidated query operator objects instead of bound parameters.
2. **OS Command / Code Injection (`CWE-78`, `CWE-94`, `CWE-95`):** Untrusted input reaching `subprocess(..., shell=True)`, `os.system`, `os.popen`, `eval`, `exec`, or `child_process.exec`.
3. **Path Traversal & Arbitrary File Access (`CWE-22`):** Joining user-controlled paths without canonicalization (`Path.resolve()`) and strict containment verification (`is_relative_to(BASE_DIR)`).
4. **XSS & Server-Side Template Injection (`CWE-79`, `CWE-1336`):** Auto-escaping disabled (`autoescape=False`, `|safe`, `dangerouslySetInnerHTML`, `innerHTML`), or user input compiled as a template (`render_template_string`, `Template(user_input)`).
5. **Server-Side Request Forgery (`CWE-918`):** User-controlled URLs or hosts passed to HTTP clients (`requests`, `httpx`, `aiohttp`, `fetch`, `axios`) without scheme (`https`), hostname allowlist, and private/link-local IP blocking (including redirect checks).
6. **Unsafe Deserialization & XXE (`CWE-502`, `CWE-611`):** `pickle.loads`, `yaml.load` without `SafeLoader`, Java `ObjectInputStream`, or XML parsers with external entities enabled.
7. **Mass Assignment (`CWE-915`):** Binding raw request payloads directly to ORM models/schemas without an explicit field allowlist.

## Defense-in-Depth Hardening Notes (`finding_kind: "hardening_note"`)
- Missing secondary input length caps when parameterization/validation already blocks injection.
- Broad regex sanitization on already-parameterized queries.
