# Domain Playbook: `input-dataflow` (Injection, XSS, Routing, SSRF, Traversal & Deserialization)

Strictly defensive, read-only source audit checklist. Always trace untrusted inputs from **source** (HTTP params, headers, cookies, request bodies, filenames, webhooks, OAuth params, DB-stored user content, CLI/config inputs) through sanitizers/validators to **sink**. Cite exact `file_path:start_line-end_line`, verbatim code, and CWE.

---

## Primary Vulnerability Classes (`finding_kind: "vulnerability"`)

### 1. SQL, NoSQL, LDAP, XPath & GraphQL Injection (`CWE-89`, `CWE-943`, `CWE-90`)
- **Direct & ORM SQL injection:** Untrusted data interpolated via f-strings, `%`, `.format()`, or `+` into SQL queries, ORM escape hatches (`QuerySet.extra()`, `RawSQL`, `.raw()`, Sequelize `literal()`, Prisma `$queryRawUnsafe`, SQLAlchemy `text()`), or dynamic **SQL identifiers** (`ORDER BY`, `GROUP BY`, column/table names) without an explicit static allowlist.
- **Second-order SQLi:** Values stored safely via ORM/prepared statements and later concatenated into raw SQL in background jobs, reports, or migrations.
- **NoSQL / LDAP / XPath injection:** Passing unvalidated JSON objects directly into MongoDB queries (`$ne`, `$gt`, `$where`, `$regex`), or interpolating raw input into LDAP/XPath filters.

### 2. OS Command, Argument & Code Injection (`CWE-78`, `CWE-88`, `CWE-94`, `CWE-95`)
- **Command injection (`CWE-78`):** Untrusted input reaching `subprocess(..., shell=True)`, `os.system`, `os.popen`, `child_process.exec`, `Runtime.exec(String)`, or `exec()`/`system()` in PHP/Ruby.
- **Argument / flag injection (`CWE-88`):** Untrusted values starting with `-` passed even to `shell=False` commands (`git`, `tar`, `rsync`, `curl`, `ssh`, `find`, `openssl`, `imagemagick`) without `--` option terminator or strict format validation (e.g., `--upload-pack=...`, `--checkpoint-action=exec=...`).
- **Dynamic code evaluation (`CWE-94`, `CWE-95`):** `eval`, `exec`, `compile`, `Function()`, `vm.runInNewContext` (not a security sandbox!), dynamic `importlib.import_module` / `__import__` with untrusted module paths, or code-generation templates writing unsanitized values into `.py`/`.js` files.

### 3. Cross-Site Scripting (XSS) & Server-Side Template Injection (`CWE-79`, `CWE-1336`)
- **Server-side XSS:** Disabling auto-escaping (`autoescape=False`, Jinja `|safe`, Django `mark_safe` / `format_html` with pre-formatted strings, Rails `html_safe`, Go `template.HTML`), injecting unescaped values into HTML attributes, `<script>` blocks (JSON without escaping `<`, `>`, `&`, U+2028/U+2029), or `href`/`src` allowing `javascript:`/`data:`/`vbscript:` schemes.
- **DOM-based XSS:** Untrusted data (URL hash/query, `postMessage` without `origin` check, AJAX `responseText`, server-rendered attributes) flowing into `.html()`, `innerHTML`, `outerHTML`, `document.write()`, `insertAdjacentHTML()`, `dangerouslySetInnerHTML`, `v-html`, or `$()` jQuery selector/HTML parsing. Watch for **entity-decoding pitfalls** where `.text()` / `textContent` decodes HTML entities and passes the decoded string into `.html()`.
- **SSTI (`CWE-1336`):** User-controlled strings compiled as templates (`render_template_string`, `jinja2.Template(user_input)`, Django `Template(user_input)`, Mako, Handlebars, Pug, Twig, Thymeleaf expression evaluation).

### 4. URL Routing, Regex Injection, ReDoS & Open Redirects (`CWE-1333`, `CWE-601`, `CWE-113`)
- **Regex injection & ReDoS (`CWE-1333`):** Interpolating unescaped user/editor strings (slugs, paths, search terms) into compiled regexes (`re.compile`, `re_path`, `LazyURLResolver`, `new RegExp`) causing 500 crashes, route hijacking, or catastrophic backtracking (`(a+)+`, overlapping alternations).
- **Open Redirects (`CWE-601`):** Redirecting to user-supplied `next`/`redirect`/`return_url` without validating relative-only path AND blocking protocol-relative URLs (`//evil.com`, `/\evil.com`, `///evil.com`, control chars, or case/whitespace bypasses).
- **CRLF / HTTP Response Splitting (`CWE-113`):** Unsanitized `\r`/`\n` in values placed into HTTP response headers (`Location`, `Set-Cookie`, `Content-Disposition`) or email headers.

### 5. Path Traversal, Archive Extraction (Zip Slip) & Symlink Abuse (`CWE-22`, `CWE-59`)
- **Path traversal (`CWE-22`):** Joining user filenames/paths without canonicalization (`Path.resolve()` / `os.path.realpath()`) and strict containment verification (`resolved.is_relative_to(BASE_DIR)`). Remember Python's `os.path.join(base, "/etc/passwd")` silently discards `base`!
- **Zip Slip & Tar Slip:** Extracting `zipfile`/`tarfile`/archive entries without rejecting `..`, absolute paths, symlinks/hardlinks pointing outside target root (or Python `tarfile.extractall()` without `filter="data"`).
- **Unsafe file uploads (`CWE-434`):** Serving uploaded files from the same origin without `Content-Disposition: attachment` and safe MIME allowlist (stored XSS via `.svg`/`.html`/`.xml`), or storing uploads inside executable webroots.

### 6. Server-Side Request Forgery (SSRF) (`CWE-918`)
- User-controlled URLs, webhooks, avatar/import fetchers, PDF/HTML renderers (wkhtmltopdf, headless Chrome, WeasyPrint), or image processors fetching arbitrary URLs without:
  1. Strict scheme allowlist (`https` only, blocking `file://`, `gopher://`, `dict://`, `ftp://`).
  2. DNS resolution check blocking loopback (`127.0.0.0/8`, `::1`), RFC1918 private ranges, link-local / cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), and IPv4-mapped IPv6 (`::ffff:169.254.169.254`).
  3. Re-validating every HTTP 3xx redirect target and mitigating DNS rebinding (connecting to the validated IP).

### 7. Unsafe Deserialization, XXE, Prototype Pollution & Mass Assignment (`CWE-502`, `CWE-611`, `CWE-1321`, `CWE-915`)
- **Deserialization (`CWE-502`):** `pickle.loads`, `marshal.loads`, `shelve`, `yaml.load` without `SafeLoader`, `jsonpickle`, Java `ObjectInputStream`, PHP `unserialize()`, Ruby `Marshal.load`, .NET `BinaryFormatter`.
- **XXE (`CWE-611`):** XML/SVG/XSLT/DOCX/SAML parsers (`xml.etree`, `lxml` with `resolve_entities=True`, `minidom`, Java `DocumentBuilderFactory`/`SAXParserFactory` without `disallow-doctype-decl`).
- **Prototype Pollution (`CWE-1321`):** Recursive object merge/clone/path-setters in JS/TS (`target[key] = value`) failing to block `__proto__`, `constructor`, and `prototype`.
- **Mass Assignment (`CWE-915`):** Binding raw request dicts/JSON directly to ORM models (`Model(**request.json)`, `ModelForm` with `fields = "__all__"`) without explicit field allowlists.

---

## Defense-in-Depth Hardening Notes (`finding_kind: "hardening_note"`)
- Missing secondary input length limits when parameterization/escaping already prevents injection.
- `mark_safe()` / `dangerouslySetInnerHTML` wrapping currently static or server-controlled strings that lack defensive escaping against future refactors.
- Local CLI `urlopen` lacking an explicit `http`/`https` scheme check when invoked only by a local developer.

## Mandatory Pre-Submission Check
- Verify Django/Jinja/React auto-escaping, ORM parameterization (`quote_name` + `%s`), and upstream validators/serializers before reporting an injection or XSS finding.
- Distinguish **unauthenticated** vs. **authenticated staff/editor** reachability when calibrating severity.
