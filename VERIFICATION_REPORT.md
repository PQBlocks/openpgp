# Verification Report (`pqblocks-openpgp`)

## 1. Package Identity

| Field | Value |
|---|---|
| Distribution Name | `pqblocks-openpgp` |
| Import Package | `pqblocks_openpgp` |
| Version | `0.1.0` |
| CLI Command | `pqblocks-openpgp` |
| Cryptographic Backends | `cryptography>=47.0.0` (`51.0.1` tested) and `liboqs-python>=0.16.0.1` (`0.17.0` / `liboqs 0.16.0` tested) |
| Python Runtime | `3.13.14` tested (requires `>=3.10`) |
| Repository | `https://github.com/PQBlocks/openpgp` |

## 2. Verification Summary

- **Full Pytest Suite**: `168 passed` in `10.69s` (`0 failed`, `0 skipped`), with `92%` line coverage (`661` statements, `55` missed) and `88%` combined branch+line coverage (`222` branches).
- **NIST ACVP Vectors (`~/.cache/pqc-vectors/`)**:
  - `ML-KEM-encapDecap-FIPS203-tr1` (seed decapsulation): `15 / 15` ML-KEM-768 and `15 / 15` ML-KEM-1024 passed.
  - `ML-DSA-sigVer-FIPS204` (external, pure, no-context): `1 / 1` ML-DSA-65 and `1 / 1` ML-DSA-87 passed.
  - `SLH-DSA-sigVer-FIPS205` (external, pure, no-context): `1 / 1` `SLH-DSA-SHAKE-128s`, `1 / 1` `SLH-DSA-SHA2-128s`, and `1 / 1` `SLH-DSA-SHAKE-256s` passed.
- **Project Wycheproof Vectors (`~/.cache/pqc-vectors/`)**:
  - `mldsa_65_verify_test` (empty-context): `203 / 203` passed.
  - `mldsa_87_verify_test` (empty-context): `234 / 234` passed.
  - **Total Wycheproof**: `437 / 437` passed.
- **RFC 9980 Wire & Composite Verification**:
  - Composite KEM ID 35 (`X25519 || ML-KEM-768`) PKESK roundtrip, implicit-rejection + AES-256-KW tamper rejection, and `tests/fixtures/rfc9980_kat.json` byte-length anchors passed.
  - Composite Signature ID 30 (`Ed25519 || ML-DSA-65`, `3373` octets) dual-verification and single-component tamper rejection passed.
  - Streaming SEIPD v2 (`SeipdEncoder` / `SeipdDecoder`) chunked `1 MiB` / `1.5 MiB` roundtrips and GCM tag tamper rejection passed.
- **CLI & Packaging**:
  - `python3 -m pqblocks_openpgp --help`, `./bin/pqblocks-openpgp --help`, `pqblocks-openpgp compliance --check=cnsa2.0,fips203` (exit `0`), and invalid check exit `2` verified.
  - Distribution wheel and sdist include `pqblocks_openpgp/py.typed` and pass `twine check --strict`.

## 3. Scope Boundaries & Honest Limitations

- **No FIPS 140-3 Certification Claim**: This SDK is conformance-verified against NIST ACVP, Project Wycheproof, and RFC 9980 vectors; it is not FIPS 140-3 certified.
- **Unsupported / Deferred Primitives**: ML-KEM-512, ML-DSA-44, `ml_kem_1024_encapsulate`, and end-to-end Composite KEM ID 36 (`X448 || ML-KEM-1024`) `encrypt`/`decrypt` are not shipped in `v0.1.0`.
- **Packet Scope**: Full OpenPGP transferable key/message packet parsing outside ID 35 PKESK, ID 30 composite signatures, and SEIPD v2 streams is out of scope.
