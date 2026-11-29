# Domain Playbook: `auth-access` (Authentication, Sessions, RBAC, Multi-Tenancy & State Integrity)

Strictly defensive, read-only source audit checklist. Cite exact `file_path:start_line-end_line`, verbatim code, and CWE.

---

## Primary Vulnerability Classes (`finding_kind: "vulnerability"`)

### 1. Missing Authentication & Auth Bypass (`CWE-306`, `CWE-287`)
- **Unauthenticated sensitive endpoints:** Admin views, mutation endpoints, GraphQL mutations/queries, WebSocket handshakes, background job triggers, or file download routes missing authentication middleware/decorators.
- **Pre-auth ordering flaws:** Redirects, early-return branches, cache lookups, or metadata queries executing **before** `login_required` / `is_authenticated` / authorization checks (leaking existence, target URLs, or cached private responses).
- **Fallback / fail-open auth logic:** `except Exception: return True`, empty secret fallbacks, disabled auth under non-default headers/params, or path-matching bypasses (trailing slash, case sensitivity, `..` normalization, `/api/v1/public/../admin`).

### 2. Broken Object-Level Authorization / IDOR & Multi-Tenant Isolation (`CWE-639`, `CWE-284`)
- **Missing ownership/tenant scoping:** Querying records by user-supplied `id`, `uuid`, `slug`, `site_id`, `org_id`, or `tenant_id` (e.g., `Model.objects.get(pk=id)`) without filtering by `owner=request.user` or verified tenant membership.
- **Cross-site / cross-tenant parameter tampering:** Accepting client-supplied `?site=`, `?tenant=`, `X-Tenant-Id`, or nested foreign keys (e.g., attaching another tenant's `placeholder_id`, `attachment_id`, or `group_id`) without verifying cross-tenant permission.
- **Indirect / list / search / export leaks:** List views, autocomplete endpoints, tree/menu APIs, CSV/PDF exports, or notification/audit endpoints returning titles, URLs, emails, or metadata of objects the caller lacks view permission on.

### 3. Broken Function-Level Authorization & Privilege Escalation (`CWE-862`, `CWE-863`, `CWE-269`)
- **Auth-only checks on privileged actions:** Endpoints checking `is_authenticated` or `is_staff` without checking the specific role, scope, or object permission (`add`/`change`/`delete`/`publish`/`move`/`copy`).
- **Asymmetric checks across action variants:** Authorization enforced on primary CRUD paths (`create`/`update`) while sibling paths (`move` to root `target=None`, `copy_language`, bulk actions, import/export, GraphQL batching, CLI/management helpers) omit or check the wrong permission (e.g., checking source permission but not destination permission).
- **Cross-app / namespace permission confusion (`CWE-269`):** Filtering permissions by unqualified name (`codename__in=...`) without scoping by `app_label` / `content_type` / resource namespace, letting a delegated sub-admin grant unintended privileges in other apps.
- **Self-escalation via profile/registration:** Allowing user-supplied `role`, `is_staff`, `is_superuser`, `permissions`, `groups`, or `verified` during signup or profile update.

### 4. Permission Caching, Session Lifecycle & Revocation Failures (`CWE-613`, `CWE-384`)
- **Stale permission / page cache after revocation (`CWE-613`):**
  - Changing object permissions, group memberships (`m2m_changed` including `pre_clear`/`post_clear`), view restrictions, or roles without invalidating **both** permission caches and rendered page/fragment caches.
  - Permission reassignment clearing only the *new* assignee's cache while leaving the *previous* user/group's cached grants intact.
  - Cache version/namespace keys whose TTL expires before cached entries (allowing version counter reset / wrap-around to resurrect stale revoked permissions).
- **Session management flaws (`CWE-384`, `CWE-613`):** Session fixation (failing to rotate session ID on login or privilege change), missing server-side invalidation on logout/password change/account disable, or unbounded session lifetimes.

### 5. JWT, OAuth 2.0, OIDC & SSO Flaws (`CWE-347`, `CWE-287`, `CWE-601`)
- **JWT verification weaknesses:** Accepting `alg: none`, calling `decode(..., verify=False)` / `verify_signature=False`, symmetric/asymmetric algorithm confusion (`RS256` public key accepted as `HS256` HMAC secret), unvalidated `kid`/`jku`/`x5u` headers (path traversal, SQLi, SSRF), or missing `exp`, `nbf`, `iss`, and `aud` validation.
- **OAuth 2.0 / OIDC vulnerabilities:** Missing `state` (login CSRF / account-linking takeover), missing PKCE on public clients, loose `redirect_uri` matching (substring/prefix/regex bypass leaking authorization codes or tokens), missing `nonce` or `id_token` signature/`aud`/`iss` verification, or auto-linking OAuth accounts solely on unverified `email` claims.

### 6. Password Reset, MFA, Account Recovery & Race Conditions (`CWE-640`, `CWE-362`, `CWE-352`)
- **Account recovery & MFA bypass:** Predictable/short reset tokens, non-expiring or reusable reset links, Host header poisoning in reset emails, step-skipping MFA (issuing full session cookie before second factor completes), or unlimited brute-force on 4–6 digit OTPs.
- **TOCTOU & Concurrency flaws (`CWE-362`):** Check-then-act gaps in quota enforcement, balance transfers, coupon/invite redemption, or single-use token consumption lacking DB-level atomic updates / `SELECT FOR UPDATE` / unique constraints.
- **State-changing CSRF (`CWE-352`):** Cookie-authenticated state mutations (`POST`/`PUT`/`PATCH`/`DELETE`, or `GET` endpoints that mutate state!) missing CSRF token verification, using `@csrf_exempt` unnecessarily, or relying on broken Origin/Referer checks.

---

## Defense-in-Depth Hardening Notes (`finding_kind: "hardening_note"`)
- Missing secondary brute-force rate limiting or lockout on non-privileged endpoints when strong credentials/MFA are required.
- Suboptimal flags (`HttpOnly`/`SameSite`/`Secure`) on non-sensitive UI preference cookies.
- Non-security cache versioning omission on low-impact metadata (e.g., `X-Frame-Options` header cache when primary framing protections remain).

## Mandatory Pre-Submission Verification
1. **Check central enforcement:** Inspect URL router mounts, global middleware (`MIDDLEWARE`), blueprint/router hooks (`before_request`, FastAPI `Depends`), DRF `DEFAULT_PERMISSION_CLASSES`, and base controller/admin classes before claiming an endpoint is unauthenticated or unauthorized.
2. **Trace the exact call chain:** Verify whether downstream service/ORM helpers enforce permissions or tenant filters before reporting a controller gap.
3. **Check preconditions:** Note whether a flaw is exploitable by an unauthenticated user, authenticated regular user, or already-privileged staff/admin, and note any non-default configuration flags required.
