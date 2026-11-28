# Domain Playbook: `auth-access` (Authentication, Sessions & Authorization)

Strictly defensive, read-only source audit checklist. Cite exact `file_path:start_line-end_line` and verbatim code.

## Primary Vulnerability Classes (`finding_kind: "vulnerability"`)
1. **Missing Authentication (`CWE-306`):** Non-public routes, admin actions, or mutation endpoints lacking auth middleware/decorators.
2. **Broken Object-Level Authorization / IDOR (`CWE-639`):** Endpoints accepting an object identifier (`user_id`, `order_id`, `doc_id`, `tenant_id`) without verifying the authenticated subject owns or is authorized for that exact record.
3. **Missing Function-Level Authorization (`CWE-862`):** Privileged/admin operations checking authentication only, without role/scope/tenant enforcement.
4. **Broken JWT / Session Verification (`CWE-347`, `CWE-384`, `CWE-613`):**
   - Accepting `alg: none`, unverified `decode(..., verify=False)`, or hardcoded signing secrets.
   - Session fixation (not regenerating session ID on login) or missing expiration/revocation checks.
5. **Authentication Bypass & State-Changing CSRF (`CWE-287`, `CWE-352`):** Cookie-authenticated state-changing endpoints lacking CSRF token or `SameSite` protection when cross-site requests are possible.

## Defense-in-Depth Hardening Notes (`finding_kind: "hardening_note"`)
- Missing secondary rate-limiting or account lockout when primary auth verification is intact.
- Suboptimal cookie flags on non-sensitive preference cookies or missing idle-timeout tuning.

## Mandatory Pre-Submission Check
Before reporting any route as unauthenticated, inspect router mounts, global middleware, blueprint hooks (`before_request`), and base controller classes to ensure auth is not enforced centrally.
