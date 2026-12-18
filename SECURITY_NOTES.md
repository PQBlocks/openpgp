# Security Notes & Threat Model (`pqblocks-openpgp`)

## 1. Cryptographic Delegation & Validation Status

- **Backends**:
  - `cryptography` (`>=47.0.0`): ML-KEM-768 and ML-KEM-1024 (FIPS 203), X25519 and X448 (RFC 7748), Ed25519 (RFC 8032), AES-256-GCM (SEIPD v2), and AES-256-KW (RFC 3394).
  - `liboqs-python` (`>=0.16.0.1`): ML-DSA-65 and ML-DSA-87 (FIPS 204) and SLH-DSA parameter sets `32` (`SLH_DSA_PURE_SHAKE_128S`), `33` (`SLH_DSA_PURE_SHA2_128S`), and `34` (`SLH_DSA_PURE_SHAKE_256S`) (FIPS 205).
  - Python `hashlib.sha3_256`: RFC 9980 §4.2.1 `multi_key_combine` KEK derivation.
- **No hand-rolled primitive arithmetic**: No lattice, NTT, hash-tree, or block-cipher math is implemented in Python.
- **FIPS Posture**: This Python SDK is **not FIPS 140-3 certified**. It is conformance-verified against NIST ACVP (`ML-KEM-encapDecap-FIPS203-tr1`, `ML-DSA-sigVer-FIPS204`, `SLH-DSA-sigVer-FIPS205`), Project Wycheproof (`mldsa_65_verify_test`, `mldsa_87_verify_test`), and RFC 9980 test vectors.

## 2. Side-Channel & Memory Safety Considerations

- Constant-time execution guarantees are inherited solely from the underlying `cryptography` (OpenSSL/Rust) and `liboqs` C libraries; this Python wrapper adds no extra side-channel hardening.
- Private keys (`dk` 64-byte ML-KEM seeds, `sk` X25519/X448/ML-DSA/SLH-DSA byte strings) are returned as immutable Python `bytes` objects managed by CPython garbage collection. Deterministic memory zeroization is **not** guaranteed in pure Python; callers handling high-value keys should use restrictive permissions (`0600`), encrypted storage, or HSM/KMS isolation.
- Randomness is sourced exclusively from the OS CSPRNG via `os.urandom` (SEIPD v2 nonces) and the underlying `cryptography` / `liboqs` key generation routines.

## 3. Input Validation & Fail-Closed Guarantees

| Surface | Validation Behavior | Failure Mode |
|---|---|---|
| `ml_kem_768_*` / `ml_kem_1024_*` | Enforces exact byte lengths (`ek=1184/1568`, `dk=64`, `ct=1088/1568`) and `bytes`/`bytearray` types | `TypeError` / `ValueError` |
| `ml_kem_*_decapsulate` | Tampered ciphertexts follow FIPS 203 §7.3 implicit rejection (returns pseudorandom 32-byte shared secret rather than leaking oracle errors) | 32 B implicit-rejection secret; downstream `composite_decrypt` fails AES-256-KW integrity check (`InvalidUnwrap`) |
| `composite_encrypt` / `composite_decrypt` | Validates composite key sizes (`pk=1216`, `sk=96`), AES-KW session key length (`>=16` and multiple of 8), and PKESK framing | `TypeError` / `ValueError` / `InvalidUnwrap` |
| `ml_dsa_*_verify` / `slh_dsa_verify` | Enforces public key lengths and parameter IDs `{32, 33, 34}`; tampered/invalid signatures return `False` | `TypeError` / `ValueError` on bad args; `False` on invalid sig |
| `composite_verify` | Enforces exact `3373`-byte signature (`64 \|\| 3309`) and verifies **both** Ed25519 and ML-DSA-65 components | `False` if either fails or length mismatches |
| `SeipdEncoder` / `SeipdDecoder` | Enforces 32-byte AES key, `chunk_size` in `1..65536`, AAD `<= 64 KiB`, payload `<= 100 MiB`, SEIPD version `2`, and GCM 16-byte tag | `TypeError` / `ValueError` / `InvalidTagError` |

## 4. Scope Boundaries

- Composite KEM ID 36 (`X448 || ML-KEM-1024`) ships `composite_keypair_id36()` and `ml_kem_1024_decapsulate()`; end-to-end ID 36 PKESK `encrypt`/`decrypt` is not included in `v0.1.0`.
- Full OpenPGP transferable key/message packet parsing beyond ID 35 PKESK, ID 30 composite signatures, and SEIPD v2 streams is out of scope.
- `pqblocks-openpgp compliance` checks runtime cryptographic backend availability and CycloneDX CBOM generation; it is not an external PKI or audit-attestation service.
