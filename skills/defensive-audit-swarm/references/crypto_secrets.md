# Domain Playbook: `crypto-secrets` (Cryptography, Secrets & Sensitive Data Exposure)

Strictly defensive, read-only source audit checklist.

## Primary Vulnerability Classes (`finding_kind: "vulnerability"`)
1. **Hardcoded Credentials & Signing Keys (`CWE-798`, `CWE-321`):** API keys, JWT secrets, database passwords, private keys, or default fallback secrets committed in source or config.
2. **Weak Password Hashing (`CWE-328`, `CWE-916`):** Passwords hashed with MD5, SHA-1, or plain/unsalted SHA-256 instead of Argon2id, scrypt, bcrypt, or PBKDF2 with sufficient cost/salt.
3. **Predictable PRNG for Security Tokens (`CWE-338`):** Using `random` / `Math.random()` instead of `secrets` / `crypto.randomBytes()` for session IDs, CSRF tokens, password resets, or API keys.
4. **Broken Encryption / TLS Verification (`CWE-295`, `CWE-327`, `CWE-319`):** `verify=False`, `InsecureSkipVerify: true`, ECB mode, static IVs/nonces, or cleartext transmission of credentials/tokens.
5. **Sensitive Data in Logs & Verbose Errors (`CWE-532`, `CWE-209`):** Logging passwords/tokens/PII or returning stack traces/internal secrets in HTTP responses.

## Defense-in-Depth Hardening Notes (`finding_kind: "hardening_note"`)
- Non-security checksums (e.g., cache keys or ETag fingerprints) using MD5/SHA-1 where collision resistance is not a security boundary.
- Missing explicit TLS minimum version pin when runtime defaults already enforce TLS 1.2+.
