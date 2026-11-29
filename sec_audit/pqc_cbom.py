"""Post-Quantum Cryptography (PQC) Readiness Scanner & CycloneDX 1.6 CBOM Generator.

Provides strictly defensive, offline static cryptographic asset discovery and
quantum-readiness assessment across Python, JavaScript/TypeScript, Go, Java,
C/C++, Rust, Ruby, PHP, PEM/X.509 artifacts, JWT configs, and TLS/SSH configs:

  1. Classifies every discovered cryptographic primitive into:
       - `quantum_vulnerable` (Shor-broken asymmetric: RSA, ECDSA, ECDH, Ed25519,
         X25519, DSA, DH, JWT RS*/ES*/PS*/EdDSA, classical TLS/SSH KEX)
       - `quantum_weakened` (Grover-halved symmetric/hash: AES-128, 3DES, SHA-224)
       - `pqc_ready` (NIST FIPS 203 ML-KEM / hybrid X25519MLKEM768, FIPS 204 ML-DSA,
         FIPS 205 SLH-DSA, XMSS/LMS, AES-256-GCM, ChaCha20-Poly1305, SHA-384/512/SHA3)
  2. Emits calibrated `finding_kind="hardening_note"` candidates for the SQLite
     blackboard (`low` for Shor-vulnerable asymmetric, `info` for Grover-weakened)
     so PQC migration items never falsely trigger `critical,high` CI vuln gates.
  3. Exports a standards-compliant CycloneDX 1.6 Cryptographic Bill of Materials
     (`cbom.cdx.json`) and a human-readable `pqc_readiness.md` migration report.
  4. Auto-detects optional local `cbomkit-theia` CLI if installed in `$PATH`.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sec_audit import __version__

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

SCAN_SUFFIXES = {
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".go",
    ".java",
    ".kt",
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".rs",
    ".rb",
    ".php",
    ".cs",
    ".swift",
    ".pem",
    ".crt",
    ".cer",
    ".key",
    ".pub",
    ".conf",
    ".cfg",
    ".ini",
    ".yml",
    ".yaml",
    ".toml",
    ".json",
    ".env",
    ".tf",
    ".hcl",
}

MAX_FILE_BYTES = 512 * 1024


@dataclass(frozen=True)
class CryptoRule:
    rule_id: str
    algorithm: str
    family: str
    primitive: str  # CycloneDX algorithmProperties.primitive (pke, signature, key-agree, kem, ae, block-cipher, hash, mac, kdf)
    quantum_status: str  # quantum_vulnerable | quantum_weakened | pqc_ready
    nist_quantum_level: int  # 0 = broken/weakened, 1/3/5 = NIST PQ security level
    nist_target: str
    threat_class: str
    pattern: re.Pattern[str]
    crypto_functions: tuple[str, ...]
    parameter_set: str = ""
    severity: str = "low"  # For blackboard hardening_note candidates


CRYPTO_RULES: tuple[CryptoRule, ...] = (
    # --- PQC-Ready / Hybrid NIST FIPS 203 / 204 / 205 Primitives ---
    CryptoRule(
        rule_id="PQC-READY-MLKEM",
        algorithm="ML-KEM / Hybrid X25519MLKEM",
        family="ML-KEM",
        primitive="kem",
        quantum_status="pqc_ready",
        nist_quantum_level=3,
        nist_target="NIST FIPS 203 (ML-KEM-768 / ML-KEM-1024)",
        threat_class="Quantum-Resistant Key Encapsulation",
        pattern=re.compile(
            r"(?i)(?:\bML[-_]?KEM(?:[-_]?(?:512|768|1024))?\b|\bX25519MLKEM768\b|\bSecP256r1MLKEM768\b|"
            r"\bKyber(?:512|768|1024)?\b|\boqs\.KeyEncapsulation\b|\bcircl/kem/mlkem\b|\bmlkem\.(?:New|Decapsulate|Encapsulate)\b)"
        ),
        crypto_functions=("encapsulate", "decapsulate", "keygen"),
        parameter_set="768",
        severity="info",
    ),
    CryptoRule(
        rule_id="PQC-READY-MLDSA",
        algorithm="ML-DSA (Dilithium)",
        family="ML-DSA",
        primitive="signature",
        quantum_status="pqc_ready",
        nist_quantum_level=3,
        nist_target="NIST FIPS 204 (ML-DSA-65 / ML-DSA-87)",
        threat_class="Quantum-Resistant Digital Signature",
        pattern=re.compile(
            r"(?i)(?:\bML[-_]?DSA(?:[-_]?(?:44|65|87))?\b|\bDilithium[235]?\b|\boqs\.Signature\b|\bcircl/sign/mldsa\b)"
        ),
        crypto_functions=("sign", "verify", "keygen"),
        parameter_set="65",
        severity="info",
    ),
    CryptoRule(
        rule_id="PQC-READY-SLHDSA",
        algorithm="SLH-DSA / Hash-Based Signatures",
        family="SLH-DSA",
        primitive="signature",
        quantum_status="pqc_ready",
        nist_quantum_level=3,
        nist_target="NIST FIPS 205 (SLH-DSA) / SP 800-208 (LMS/XMSS)",
        threat_class="Quantum-Resistant Stateless/Stateful Hash Signature",
        pattern=re.compile(r"(?i)(?:\bSLH[-_]?DSA\b|\bSPHINCS\+?\b|\bXMSS(?:MT)?\b|\bHSS[-_]?LMS\b)"),
        crypto_functions=("sign", "verify"),
        severity="info",
    ),
    CryptoRule(
        rule_id="PQC-READY-AES256",
        algorithm="AES-256 / ChaCha20-Poly1305",
        family="AES-256",
        primitive="ae",
        quantum_status="pqc_ready",
        nist_quantum_level=1,
        nist_target="AES-256-GCM / ChaCha20-Poly1305 (128-bit PQ security under Grover)",
        threat_class="Quantum-Safe Symmetric AEAD",
        pattern=re.compile(
            r"(?i)(?:\bAES[-_]?256[-_]?(?:GCM|CBC|CTR|CCM)\b|\bChaCha20[-_]?Poly1305\b|"
            r"\baes256\b|\bAESGCM\.generate_key\(\s*bit_length\s*=\s*256\s*\))"
        ),
        crypto_functions=("encrypt", "decrypt"),
        parameter_set="256",
        severity="info",
    ),
    CryptoRule(
        rule_id="PQC-READY-SHA384-512",
        algorithm="SHA-384 / SHA-512 / SHA-3 / BLAKE2b",
        family="SHA-384/512",
        primitive="hash",
        quantum_status="pqc_ready",
        nist_quantum_level=1,
        nist_target="SHA-384 / SHA-512 / SHA3-256+ (Grover-resilient)",
        threat_class="Quantum-Safe Cryptographic Hash",
        pattern=re.compile(
            r"(?i)(?:\bhashlib\.(?:sha384|sha512|sha3_256|sha3_384|sha3_512|blake2b)\b|"
            r"\bcrypto\.createHash\(\s*['\"](?:sha384|sha512|sha3-256|sha3-384|sha3-512)['\"]|"
            r"\bsha512\.New\b|\bsha3\.New(?:256|384|512)\b|\bMessageDigest\.getInstance\(\s*\"SHA-(?:384|512)\"\s*\))"
        ),
        crypto_functions=("digest",),
        parameter_set="384",
        severity="info",
    ),
    # --- Shor-Vulnerable Asymmetric Primitives ---
    CryptoRule(
        rule_id="PQC-VULN-RSA",
        algorithm="RSA",
        family="RSA",
        primitive="pke",
        quantum_status="quantum_vulnerable",
        nist_quantum_level=0,
        nist_target="Migrate key exchange/encryption to ML-KEM (FIPS 203) and signatures to ML-DSA (FIPS 204)",
        threat_class="Shor's Algorithm (Harvest Now, Decrypt Later & Forgery)",
        pattern=re.compile(
            r"(?:\brsa\.generate_private_key\s*\(|\bRSA\.generate\s*\(|\brsa\.GenerateKey\s*\(|"
            r"\bcrypto\.generateKeyPair(?:Sync)?\(\s*['\"]rsa['\"]|"
            r"\bKeyPairGenerator\.getInstance\(\s*\"RSA\"\s*\)|\bCipher\.getInstance\(\s*\"RSA/|"
            r"\bRSA_generate_key(?:_ex)?\s*\(|\bEVP_PKEY_RSA\b|-----BEGIN RSA PRIVATE KEY-----)"
        ),
        crypto_functions=("keygen", "encrypt", "decrypt", "sign", "verify"),
        severity="low",
    ),
    CryptoRule(
        rule_id="PQC-VULN-ECDSA-ECDH",
        algorithm="ECDSA / ECDH (NIST P-curves / secp256k1)",
        family="ECDSA/ECDH",
        primitive="key-agree",
        quantum_status="quantum_vulnerable",
        nist_quantum_level=0,
        nist_target="Migrate key agreement to hybrid X25519MLKEM768 / ML-KEM (FIPS 203) and signatures to ML-DSA (FIPS 204)",
        threat_class="Shor's Algorithm (ECDLP broken on CRQC)",
        pattern=re.compile(
            r"(?:\bec\.generate_private_key\s*\(|\bec\.(?:SECP256R1|SECP384R1|SECP521R1|SECP256K1)\b|"
            r"\becdsa\.GenerateKey\s*\(|\becdh\.(?:P256|P384|P521)\b|"
            r"\bcrypto\.createECDH\s*\(|\bcrypto\.generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]|"
            r"\bKeyPairGenerator\.getInstance\(\s*\"EC\"\s*\)|\bEC_KEY_new_by_curve_name\b|"
            r"-----BEGIN EC PRIVATE KEY-----)"
        ),
        crypto_functions=("keygen", "sign", "verify", "keyderive"),
        severity="low",
    ),
    CryptoRule(
        rule_id="PQC-VULN-ED25519-X25519",
        algorithm="Ed25519 / X25519 / Ed448 / X448",
        family="Ed25519/X25519",
        primitive="signature",
        quantum_status="quantum_vulnerable",
        nist_quantum_level=0,
        nist_target="Pair X25519 with ML-KEM-768 (X25519MLKEM768) and migrate Ed25519/Ed448 to ML-DSA (FIPS 204)",
        threat_class="Shor's Algorithm (Curve25519/448 ECDLP)",
        pattern=re.compile(
            r"(?:\bEd25519PrivateKey\.generate\b|\bX25519PrivateKey\.generate\b|"
            r"\bEd448PrivateKey\.generate\b|\bX448PrivateKey\.generate\b|"
            r"\bed25519\.GenerateKey\s*\(|\becdh\.X25519\s*\(|"
            r"\bcrypto\.generateKeyPair(?:Sync)?\(\s*['\"](?:ed25519|ed448|x25519|x448)['\"])"
        ),
        crypto_functions=("keygen", "sign", "verify", "keyderive"),
        severity="low",
    ),
    CryptoRule(
        rule_id="PQC-VULN-DSA-DH",
        algorithm="DSA / Finite-Field Diffie-Hellman",
        family="DSA/DH",
        primitive="key-agree",
        quantum_status="quantum_vulnerable",
        nist_quantum_level=0,
        nist_target="Replace DH with ML-KEM (FIPS 203) and DSA with ML-DSA (FIPS 204)",
        threat_class="Shor's Algorithm (Finite-Field DLP)",
        pattern=re.compile(
            r"(?:\bdsa\.generate_private_key\s*\(|\bdh\.generate_parameters\s*\(|"
            r"\bcrypto\.createDiffieHellman\s*\(|\bKeyPairGenerator\.getInstance\(\s*\"(?:DSA|DH|DiffieHellman)\"\s*\)|"
            r"-----BEGIN DSA PRIVATE KEY-----)"
        ),
        crypto_functions=("keygen", "sign", "keyderive"),
        severity="low",
    ),
    CryptoRule(
        rule_id="PQC-VULN-JWT-ASYM",
        algorithm="JWT Classical Asymmetric Signing (RS*/PS*/ES*/EdDSA)",
        family="JWT-Asymmetric",
        primitive="signature",
        quantum_status="quantum_vulnerable",
        nist_quantum_level=0,
        nist_target="Plan crypto-agile JWT `alg` migration toward ML-DSA / composite JOSE algorithms once standardized",
        threat_class="Shor's Algorithm (Asymmetric Token Forgery)",
        pattern=re.compile(
            r"""(?:algorithms?\s*[:=]\s*[\[\(\s]*['"](?:RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA)['"]|"""
            r"""\bjwt\.(?:encode|decode|sign|verify)\b[^\n]{0,120}['"](?:RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA)['"])"""
        ),
        crypto_functions=("sign", "verify"),
        severity="low",
    ),
    CryptoRule(
        rule_id="PQC-VULN-TLS-SSH-KEX",
        algorithm="Classical TLS / SSH Key Exchange Config",
        family="TLS/SSH-KEX",
        primitive="key-agree",
        quantum_status="quantum_vulnerable",
        nist_quantum_level=0,
        nist_target="Enable hybrid PQ key exchange (e.g., X25519MLKEM768 in TLS 1.3 / mlkem768x25519-sha256 in OpenSSH)",
        threat_class="Shor's Algorithm (Harvest Now, Decrypt Later on Traffic)",
        pattern=re.compile(
            r"(?i)(?:\bssl_ecdh_curve\s+(?!.*mlkem)[^\n;]+|\bKexAlgorithms\s+(?!.*(?:mlkem|sntrup761))[^\n]+)"
        ),
        crypto_functions=("keyderive",),
        severity="low",
    ),
    # --- Grover-Weakened Symmetric / Hash Primitives ---
    CryptoRule(
        rule_id="PQC-WEAK-AES128",
        algorithm="AES-128",
        family="AES-128",
        primitive="block-cipher",
        quantum_status="quantum_weakened",
        nist_quantum_level=0,
        nist_target="Upgrade to AES-256-GCM or ChaCha20-Poly1305 (retains 128-bit security under Grover's algorithm)",
        threat_class="Grover's Algorithm (Halves Effective Symmetric Key Strength to ~64-bit)",
        pattern=re.compile(
            r"(?i)(?:\bAES[-_]?128[-_]?(?:GCM|CBC|CTR|ECB|CCM)\b|\baes128\b|"
            r"\bAESGCM\.generate_key\(\s*bit_length\s*=\s*128\s*\)|"
            r"\bKeyGenerator\.getInstance\(\s*\"AES\"\s*\)[^\n]{0,80}\.init\(\s*128\s*\))"
        ),
        crypto_functions=("encrypt", "decrypt"),
        parameter_set="128",
        severity="info",
    ),
    CryptoRule(
        rule_id="PQC-WEAK-3DES",
        algorithm="3DES / TripleDES",
        family="3DES",
        primitive="block-cipher",
        quantum_status="quantum_weakened",
        nist_quantum_level=0,
        nist_target="Replace deprecated 3DES immediately with AES-256-GCM",
        threat_class="Classical & Quantum Weak Symmetric Cipher",
        pattern=re.compile(
            r"(?i)(?:\bDES3\b|\bTripleDES\b|\bdes-ede3\b|Cipher\.getInstance\(\s*\"DESede)"
        ),
        crypto_functions=("encrypt", "decrypt"),
        parameter_set="112",
        severity="low",
    ),
)

KEY_SIZE_RE = re.compile(r"(?:key_size|modulusLength|bits)\s*[:=]\s*(\d{3,4})|\bGenerateKey\([^,]+,\s*(\d{3,4})\s*\)")


def _snippet(lines: list[str], start_line: int, max_chars: int = 240) -> str:
    if not lines:
        return ""
    idx = max(1, min(len(lines), start_line))
    return f"{idx}: {lines[idx - 1][:max_chars]}"


def _is_test_or_doc_path(rel: str) -> bool:
    low = rel.lower()
    parts = Path(low).parts
    if any(p in {"tests", "test", "test_utils", "fixtures", "docs", "doc", "locale"} for p in parts):
        return True
    name = Path(low).name
    return name.startswith("test_") or name.endswith("_test.py") or name.endswith(".spec.ts") or name.endswith(".test.js")


def _iter_scannable_files(target_dir: Path) -> dict[str, list[str]]:
    lines_by_rel: dict[str, list[str]] = {}
    for p in sorted(target_dir.rglob("*")):
        if not p.is_file():
            continue
        if any(part in IGNORED_DIRS for part in p.relative_to(target_dir).parts):
            continue
        if p.suffix.lower() not in SCAN_SUFFIXES:
            continue
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
            raw = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = p.relative_to(target_dir).as_posix()
        lines_by_rel[rel] = raw.splitlines()
    return lines_by_rel


def _run_cbomkit_theia(target_dir: Path) -> dict[str, Any]:
    """Optionally invoke PQCA `cbomkit-theia` CLI offline if installed in `$PATH`."""
    binary = shutil.which("cbomkit-theia")
    if not binary:
        return {"status": "unavailable", "binary": None, "components_found": 0}
    with tempfile.TemporaryDirectory() as tmp:
        out_file = Path(tmp) / "theia_cbom.json"
        cmd = [binary, "dir", str(target_dir), "--output", str(out_file)]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(target_dir),
                capture_output=True,
                text=True,
                timeout=90,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"status": "error", "binary": binary, "error": str(exc), "components_found": 0}
        if not out_file.is_file():
            return {
                "status": "error",
                "binary": binary,
                "returncode": proc.returncode,
                "stderr": (proc.stderr or "")[:300],
                "components_found": 0,
            }
        try:
            data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            return {"status": "error", "binary": binary, "error": str(exc), "components_found": 0}
        comps = data.get("components") if isinstance(data, dict) else []
        return {
            "status": "ok",
            "binary": binary,
            "components_found": len(comps) if isinstance(comps, list) else 0,
            "components": comps if isinstance(comps, list) else [],
        }


def scan_pqc_readiness(
    target_dir: str | Path,
    lines_by_rel: dict[str, list[str]] | None = None,
    *,
    enable_cbomkit: bool = True,
    include_tests: bool = False,
) -> dict[str, Any]:
    """Scan a local repository for cryptographic primitives and evaluate PQC readiness."""
    root = Path(target_dir).resolve()
    files_map = lines_by_rel if lines_by_rel is not None else _iter_scannable_files(root)

    assets: list[dict[str, Any]] = []
    seen_hits: set[tuple[str, int, str]] = set()
    files_scanned = 0

    for rel, lines in sorted(files_map.items()):
        if not include_tests and _is_test_or_doc_path(rel):
            continue
        if Path(rel).suffix.lower() not in SCAN_SUFFIXES:
            continue
        files_scanned += 1
        for line_no, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue
            for rule in CRYPTO_RULES:
                if not rule.pattern.search(line):
                    continue
                hit_key = (rel, line_no, rule.rule_id)
                if hit_key in seen_hits:
                    continue
                seen_hits.add(hit_key)
                param_set = rule.parameter_set
                km = KEY_SIZE_RE.search(line)
                if km:
                    param_set = km.group(1) or km.group(2) or param_set
                assets.append(
                    {
                        "rule_id": rule.rule_id,
                        "algorithm": rule.algorithm,
                        "family": rule.family,
                        "primitive": rule.primitive,
                        "parameter_set": param_set,
                        "crypto_functions": list(rule.crypto_functions),
                        "quantum_status": rule.quantum_status,
                        "nist_quantum_level": rule.nist_quantum_level,
                        "nist_target": rule.nist_target,
                        "threat_class": rule.threat_class,
                        "severity": rule.severity,
                        "file_path": rel,
                        "line": line_no,
                        "snippet": _snippet(lines, line_no),
                    }
                )

    cbomkit_meta = _run_cbomkit_theia(root) if enable_cbomkit else {"status": "disabled", "components_found": 0}

    status_counts = Counter(a["quantum_status"] for a in assets)
    family_counts = Counter(a["family"] for a in assets)

    vuln_count = status_counts.get("quantum_vulnerable", 0)
    weak_count = status_counts.get("quantum_weakened", 0)
    pqc_count = status_counts.get("pqc_ready", 0)
    pqc_asymmetric_count = sum(
        1 for a in assets if a["quantum_status"] == "pqc_ready" and a["primitive"] in ("kem", "signature")
    )

    if not assets:
        readiness_grade = "no_crypto_detected"
    elif vuln_count == 0 and weak_count == 0:
        readiness_grade = "pqc_ready"
    elif vuln_count > 0 and pqc_asymmetric_count > 0:
        readiness_grade = "hybrid_in_progress"
    elif vuln_count > 0:
        readiness_grade = "not_pqc_ready"
    else:
        readiness_grade = "symmetric_only_needs_upgrade"

    return {
        "target_dir": str(root),
        "files_scanned": files_scanned,
        "readiness_grade": readiness_grade,
        "summary": {
            "total_crypto_assets": len(assets),
            "quantum_vulnerable": vuln_count,
            "quantum_weakened": weak_count,
            "pqc_ready": pqc_count,
            "pqc_asymmetric_primitives": pqc_asymmetric_count,
            "by_family": dict(sorted(family_counts.items())),
        },
        "cbomkit_theia": {k: v for k, v in cbomkit_meta.items() if k != "components"},
        "cbomkit_components": cbomkit_meta.get("components", []),
        "assets": assets,
    }


def run_pqc_preflight(
    target_dir: str | Path,
    lines_by_rel: dict[str, list[str]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run offline PQC readiness scan and return deduplicated `hardening_note` blackboard candidates."""
    report = scan_pqc_readiness(target_dir, lines_by_rel=lines_by_rel, enable_cbomkit=False)
    findings: list[dict[str, Any]] = []
    # Deduplicate to one canonical PQC readiness hardening_note per (file_path, algorithm_family)
    seen_file_family: set[tuple[str, str]] = set()

    for asset in report["assets"]:
        if asset["quantum_status"] not in ("quantum_vulnerable", "quantum_weakened"):
            continue
        ff_key = (asset["file_path"], asset["family"])
        if ff_key in seen_file_family:
            continue
        seen_file_family.add(ff_key)
        is_shor = asset["quantum_status"] == "quantum_vulnerable"
        findings.append(
            {
                "title": (
                    f"PQC readiness: Quantum-vulnerable {asset['family']} usage in `{asset['file_path']}`"
                    if is_shor
                    else f"PQC readiness: Grover-weakened {asset['family']} usage in `{asset['file_path']}`"
                ),
                "category": "pqc-readiness",
                "cwe_id": "CWE-327",
                "owasp_ref": "A02:2021-Cryptographic-Failures",
                "severity": asset["severity"],
                "finding_kind": "hardening_note",
                "file_path": asset["file_path"],
                "start_line": asset["line"],
                "end_line": asset["line"],
                "evidence_snippet": asset["snippet"],
                "analysis": (
                    f"Detected {asset['algorithm']} (`{asset['rule_id']}`). "
                    f"Quantum risk: {asset['threat_class']}. "
                    "Tracked as a PQC readiness `hardening_note` for Harvest-Now-Decrypt-Later (HNDL) "
                    "and NIST IR 8547 migration planning."
                ),
                "remediation": (
                    f"{asset['nist_target']}. Ensure cryptographic agility (configurable algorithm "
                    "identifiers, versioned envelopes/tokens, and clean key-rotation boundaries)."
                ),
                "author_worker": "preflight-pqc",
            }
        )

    meta = {
        "status": "ok",
        "readiness_grade": report["readiness_grade"],
        "files_scanned": report["files_scanned"],
        "total_crypto_assets": report["summary"]["total_crypto_assets"],
        "quantum_vulnerable": report["summary"]["quantum_vulnerable"],
        "quantum_weakened": report["summary"]["quantum_weakened"],
        "pqc_ready": report["summary"]["pqc_ready"],
        "raw_findings": len(findings),
    }
    return findings, meta


def generate_cyclonedx_cbom(
    target_dir: str | Path,
    output_path: str | Path,
    pqc_report: dict[str, Any] | None = None,
) -> Path:
    """Export a CycloneDX 1.6 Cryptographic Bill of Materials (`cbom.cdx.json`)."""
    root = Path(target_dir).resolve()
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    report = pqc_report if pqc_report is not None else scan_pqc_readiness(root)

    # Group occurrences by (family, parameter_set, quantum_status) into CycloneDX 1.6 cryptographic-asset components
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for asset in report["assets"]:
        gkey = (asset["family"], asset["parameter_set"], asset["quantum_status"])
        if gkey not in grouped:
            grouped[gkey] = {
                "asset": asset,
                "occurrences": [],
            }
        grouped[gkey]["occurrences"].append(
            {
                "location": f"{asset['file_path']}:{asset['line']}",
                "line": asset["line"],
                "additionalContext": asset["snippet"][:200],
            }
        )

    components: list[dict[str, Any]] = []
    for idx, ((family, param_set, qstatus), bundle) in enumerate(sorted(grouped.items()), start=1):
        a = bundle["asset"]
        algo_name = f"{family}-{param_set}" if param_set and param_set not in family else family
        algo_props: dict[str, Any] = {
            "primitive": a["primitive"],
            "cryptoFunctions": a["crypto_functions"],
            "nistQuantumSecurityLevel": a["nist_quantum_level"],
        }
        if param_set:
            algo_props["parameterSetIdentifier"] = param_set

        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto-{idx:03d}-{re.sub(r'[^a-z0-9]+', '-', algo_name.lower()).strip('-')}",
                "name": algo_name,
                "description": f"{a['algorithm']} — {a['threat_class']}",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": algo_props,
                },
                "evidence": {
                    "occurrences": bundle["occurrences"][:100],
                },
                "properties": [
                    {"name": "pqc:quantum_status", "value": qstatus},
                    {"name": "pqc:rule_id", "value": a["rule_id"]},
                    {"name": "pqc:nist_migration_target", "value": a["nist_target"]},
                ],
            }
        )

    # Append any extra components discovered by local `cbomkit-theia`
    for extra in report.get("cbomkit_components") or []:
        if isinstance(extra, dict):
            components.append(extra)

    cbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "sec-audit-swarm-pqc-cbom",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": root.name,
            },
            "properties": [
                {"name": "pqc:readiness_grade", "value": report["readiness_grade"]},
                {"name": "pqc:quantum_vulnerable_count", "value": str(report["summary"]["quantum_vulnerable"])},
                {"name": "pqc:quantum_weakened_count", "value": str(report["summary"]["quantum_weakened"])},
                {"name": "pqc:pqc_ready_count", "value": str(report["summary"]["pqc_ready"])},
            ],
        },
        "components": components,
    }
    out.write_text(json.dumps(cbom, indent=2), encoding="utf-8")
    return out


def export_pqc_readiness_markdown(
    pqc_report: dict[str, Any],
    output_path: str | Path,
) -> Path:
    """Export a human-readable Post-Quantum Cryptography Readiness report (`pqc_readiness.md`)."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    summary = pqc_report["summary"]
    grade = pqc_report["readiness_grade"]

    grade_labels = {
        "pqc_ready": "PQC-READY (No quantum-vulnerable asymmetric or weakened symmetric primitives detected)",
        "hybrid_in_progress": "HYBRID MIGRATION IN PROGRESS (Both PQC/hybrid and classical asymmetric primitives detected)",
        "not_pqc_ready": "NOT PQC-READY (Shor-vulnerable asymmetric cryptography detected with no PQC/hybrid adoption)",
        "symmetric_only_needs_upgrade": "SYMMETRIC UPGRADE NEEDED (Grover-weakened symmetric/hash primitives detected)",
        "no_crypto_detected": "NO EXPLICIT CRYPTOGRAPHIC PRIMITIVES DETECTED",
    }

    lines = [
        "# Post-Quantum Cryptography (PQC) Readiness & CBOM Report",
        "",
        f"- **Target Repository:** `{pqc_report['target_dir']}`",
        f"- **Files Scanned:** {pqc_report['files_scanned']}",
        f"- **PQC Readiness Posture:** **{grade_labels.get(grade, grade)}** (`{grade}`)",
        f"- **Total Cryptographic Assets Inventoried:** {summary['total_crypto_assets']}",
        f"  - Quantum-Vulnerable (Shor-broken asymmetric): **{summary['quantum_vulnerable']}**",
        f"  - Quantum-Weakened (Grover-halved symmetric/hash): **{summary['quantum_weakened']}**",
        f"  - PQC-Ready / Quantum-Safe Primitives: **{summary['pqc_ready']}**",
        f"- **Optional `cbomkit-theia` CLI:** `{pqc_report['cbomkit_theia'].get('status', 'unavailable')}`",
        "",
        "## Cryptographic Asset Inventory",
        "",
    ]

    if not pqc_report["assets"]:
        lines.append("_No explicit cryptographic API or configuration primitives were detected statically._")
    else:
        lines.extend(
            [
                "| Status | Family | Primitive | Location | NIST PQC Migration Target |",
                "|---|---|---|---|---|",
            ]
        )
        for a in pqc_report["assets"][:150]:
            lines.append(
                f"| `{a['quantum_status']}` | {a['family']} | `{a['primitive']}` | "
                f"`{a['file_path']}:{a['line']}` | {a['nist_target']} |"
            )

    lines.extend(
        [
            "",
            "## NIST PQC Migration Checklist (FIPS 203 / 204 / 205 & IR 8547)",
            "",
            "1. **Key Establishment / TLS / Encryption-in-Transit:** Adopt hybrid **X25519MLKEM768** or **ML-KEM-768/1024 (FIPS 203)** first for long-lived sensitive data exposed to *Harvest Now, Decrypt Later (HNDL)*.",
            "2. **Digital Signatures / Code Signing / Tokens:** Plan crypto-agile migration from RSA/ECDSA/Ed25519 to **ML-DSA (FIPS 204)** or **SLH-DSA (FIPS 205)**.",
            "3. **Symmetric & Hashing:** Prefer **AES-256-GCM** / **ChaCha20-Poly1305** and **SHA-384 / SHA-512 / SHA3-256+** to maintain >=128-bit post-quantum security margin under Grover's algorithm.",
            "4. **Crypto-Agility:** Remove hardcoded algorithm assumptions, version all encrypted envelopes and signed tokens, and isolate cryptographic calls behind an abstraction layer.",
            "",
        ]
    )

    out.write_text("\n".join(lines), encoding="utf-8")
    return out
