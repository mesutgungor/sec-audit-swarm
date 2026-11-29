# Domain Playbook: `crypto-secrets` (Cryptography, Secrets, Signatures, TLS & Data Exposure)

Strictly defensive, read-only source audit checklist. Cite exact `file_path:start_line-end_line`, verbatim code, and CWE.

---

## Primary Vulnerability Classes (`finding_kind: "vulnerability"`)

### 1. Hardcoded Credentials, Signing Keys & Secrets (`CWE-798`, `CWE-321`, `CWE-522`)
- **Committed secrets:** API keys, OAuth client secrets, webhook secrets, database passwords, SSH/TLS private keys, JWT/session signing keys, cloud access keys, or CI tokens (e.g., `.coveralls.yml`, `.npmrc`, `.pypirc`, workflow files, config YAML/JSON/INI).
- **Insecure fallback defaults:** `os.getenv("SECRET_KEY", "dev-secret")` or hardcoded fallback encryption/signing keys silently activated in production when an env var is unset.
- **Weak/static key derivation:** Deriving encryption keys directly from passwords via single `SHA256(password)` without a KDF (Argon2id/scrypt/PBKDF2/HKDF) and unique random salt.

### 2. Weak Password Hashing & Storage (`CWE-328`, `CWE-916`, `CWE-256`)
- **Plaintext or reversible password storage:** Storing passwords in cleartext or encrypted with a symmetric key instead of a one-way salted password hash.
- **Fast / unsalted hashes for passwords:** Using MD5, SHA-1, SHA-256, or SHA-512 directly for password verification instead of Argon2id, scrypt, bcrypt, or PBKDF2-HMAC-SHA256 with modern iteration counts.
- **Truncation / silent bugs:** Passing >72-byte passwords into bcrypt without pre-hashing or verifying error handling, or comparing password hashes loosely.

### 3. Predictable Randomness & Weak Token Entropy (`CWE-338`, `CWE-330`)
- **Non-CSPRNG for security tokens:** Using Python `random`, JS `Math.random()`, Go `math/rand`, `uuid.uuid1()` (timestamp + MAC address), or timestamps/PIDs to generate session IDs, CSRF tokens, password reset tokens, API keys, OAuth `state`, nonces, or encryption keys instead of `secrets`, `os.urandom`, `crypto.randomBytes`, or `crypto/rand`.
- **Insufficient token entropy:** Security tokens shorter than 128 bits (e.g., 6-char hex/alphanumeric reset links or bearer tokens without strict lockout/rate limiting).

### 4. Broken Cryptographic Primitives & Modes (`CWE-327`, `CWE-329`, `CWE-347`)
- **Insecure modes & ciphers:** AES-ECB mode, DES/3DES, RC4, Blowfish, or RSA `< 2048` bits / unpadded RSA / PKCS#1 v1.5 encryption (Bleichenbacher oracle).
- **Nonce / IV reuse:** Static, zeroed, or predictable IVs/nonces in AES-GCM, ChaCha20-Poly1305, AES-CTR, or AES-CBC (especially fatal in GCM/CTR where nonce reuse leaks plaintext XOR and authentication key).
- **Missing integrity / unauthenticated encryption:** Using CBC/CTR without Encrypt-then-MAC or AEAD (AES-GCM / ChaCha20-Poly1305 / Fernet / NaCl SecretBox), enabling ciphertext malleability and padding-oracle attacks.

### 5. Timing Side-Channels & Webhook/MAC Verification Bypass (`CWE-208`, `CWE-345`, `CWE-294`)
- **Non-constant-time secret comparison (`CWE-208`):** Comparing HMACs, webhook signatures, API keys, bearer tokens, CSRF tokens, or password-reset digests with `==` / `!=` / `===` instead of `hmac.compare_digest()` / `crypto.timingSafeEqual()` / `subtle.ConstantTimeCompare()`.
- **Broken webhook / signed-payload verification (`CWE-345`, `CWE-294`):**
  - Accepting unsigned webhooks when signature header is absent or secret env var is empty.
  - Computing HMAC over re-serialized JSON instead of raw request bytes (or vice versa, causing bypass/mismatch).
  - Missing timestamp validation / replay window on signed webhooks or presigned URLs.

### 6. Broken TLS & Transport Security (`CWE-295`, `CWE-319`, `CWE-326`)
- **Disabled certificate / hostname validation:** `verify=False` (`requests`/`httpx`), `ssl._create_unverified_context()`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, or `check_hostname = False`.
- **Cleartext credential/token transport (`CWE-319`):** Sending passwords, bearer tokens, webhooks, or internal service-to-service secrets over `http://`, plaintext LDAP/SMTP/Redis/DB connections across untrusted networks.
- **Deprecated protocols/ciphers:** Explicitly pinning `SSLv2`, `SSLv3`, `TLSv1.0`, `TLSv1.1`, or weak/NULL/EXPORT cipher suites.

### 7. Sensitive Data Exposure in Logs, Errors, Caches & Temp Files (`CWE-532`, `CWE-209`, `CWE-312`, `CWE-524`)
- **Secrets/PII in logs & telemetry (`CWE-532`):** Logging `Authorization` headers, cookies, passwords, API keys, request bodies containing credentials, or dumping `os.environ` into logs/Sentry/OpenTelemetry.
- **Secrets in URLs & caches (`CWE-598`, `CWE-524`):** Passing API keys, session IDs, or reset tokens in URL query strings (leaked to browser history, proxy logs, and `Referer` headers); serving sensitive authenticated responses without `Cache-Control: no-store`.
- **Verbose errors & insecure temp storage (`CWE-209`, `CWE-377`):** Returning raw stack traces, SQL errors, or internal secret values in HTTP responses; writing secrets/keys to `/tmp` with predictable names (`mktemp`) or world-readable permissions (`0644`).

### 8. Post-Quantum Cryptography (PQC) Readiness & Crypto-Agility (`finding_kind: "hardening_note"`, `CWE-327`)
- **Shor-vulnerable asymmetric primitives (Harvest Now, Decrypt Later):** RSA, ECDSA, ECDH, Ed25519, X25519, DSA, DH, classical TLS/SSH KEX, and asymmetric JWTs (`RS*`/`ES*`/`PS*`/`EdDSA`) used to protect long-lived confidential data or root trust anchors without a migration path to **NIST FIPS 203 (ML-KEM / hybrid `X25519MLKEM768`)**, **FIPS 204 (ML-DSA)**, or **FIPS 205 (SLH-DSA)**.
- **Grover-weakened symmetric/hash primitives:** `AES-128` or `SHA-224` on long-lived data where `AES-256-GCM` / `ChaCha20-Poly1305` and `SHA-384`/`SHA-512`/`SHA3-256+` preserve >=128-bit post-quantum security margin.
- **Lack of crypto-agility:** Hardcoded cipher/curve/algorithm names scattered across business logic, unversioned ciphertext/token envelopes (cannot rotate algorithms without breaking decryption), or fixed key/signature buffer sizes incompatible with larger PQC keys/signatures.
- **Severity calibration:** Always classify PQC readiness / crypto-agility findings as `finding_kind: "hardening_note"` (`low` for Shor-vulnerable asymmetric / HNDL exposure, `info` for Grover-weakened AES-128)—never inflate PQC readiness into `high`/`critical` vulnerabilities unless the primitive is classically broken today (e.g., 512-bit RSA, MD5, 3DES).

---

## Defense-in-Depth Hardening Notes (`finding_kind: "hardening_note"`)
- Non-security checksums/fingerprints (cache keys, ETag hashes, UI widget IDs) using MD5/SHA-1 where collision resistance is not a security boundary (note: recommend `usedforsecurity=False` for FIPS compatibility).
- Missing explicit TLS 1.2+ minimum pin when runtime/OS defaults already require TLS 1.2+.
- Unreferenced legacy email/notification templates containing password placeholders with no active production caller.

## Mandatory Pre-Submission Check
- Distinguish **real committed production secrets** from dummy test fixtures (`cms/tests/`, `example.env`, `changeme` inside unit tests) before submitting `CWE-798`.
- Verify whether a `hashlib.md5`/`sha1` call touches security boundaries (passwords, signatures, tokens, integrity) versus non-security cache keys—classify non-security cache keys as `low` `hardening_note`, never `high` `vulnerability`.
