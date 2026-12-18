# Testing Guide & Inventory (`pqblocks-openpgp`)

## Prerequisites

- Python `>=3.10` with `cryptography>=47.0.0` and `liboqs-python>=0.16.0.1`
- Test dependencies: `pytest>=8.0.0` (optional coverage: `pytest-cov>=5.0.0`)
- Optional local PQC vector cache at `~/.cache/pqc-vectors/` (override with `PQC_VECTORS_DIR`) containing:
  - `ACVP-Server/gen-val/json-files/ML-KEM-encapDecap-FIPS203-tr1`
  - `ACVP-Server/gen-val/json-files/ML-DSA-sigVer-FIPS204`
  - `ACVP-Server/gen-val/json-files/SLH-DSA-sigVer-FIPS205`
  - `wycheproof/testvectors_v1/mldsa_65_verify_test.json`
  - `wycheproof/testvectors_v1/mldsa_87_verify_test.json`

When external vectors are absent (for example, on fresh CI runners), vector-backed tests skip via `pytest.skip` rather than failing collection or reporting fake passes.

## Running the Test Suite

```bash
PYTHONPATH=src pytest -v
```

With branch and line coverage:

```bash
PYTHONPATH=src pytest -v --cov=pqblocks_openpgp --cov-branch --cov-report=term-missing
```

## Test Matrix

| Test File | Scope | Pytest Items |
|---|---|---|
| `tests/test_official_vectors.py` | NIST ACVP `ML-KEM-encapDecap-FIPS203-tr1` (15 ML-KEM-768 + 15 ML-KEM-1024 seed decapsulations), `ML-DSA-sigVer-FIPS204` (ML-DSA-65/87), `SLH-DSA-sigVer-FIPS205` (IDs 32/33/34), Wycheproof `mldsa_65_verify_test` (203 no-context vectors) & `mldsa_87_verify_test` (234 no-context vectors) | 26 |
| `tests/test_s1_core.py` | ML-KEM-768 keypair/encapsulate/decapsulate contracts, implicit rejection, length/type errors, ACVP KAT roundtrip | 14 |
| `tests/test_s2_cli.py` | CLI `--help`, `--version`, `compliance --check`, exit codes (`0`/`2`), `bin/pqblocks-openpgp`, console script entry point | 17 |
| `tests/test_s3_serialization.py` | RFC 9980 ID 35 PKESK and ID 30 composite signature serialization/deserialization, malformed length checks, `tests/fixtures/rfc9980_kat.json` anchors | 22 |
| `tests/test_s4_streaming.py` | SEIPD v2 chunked streaming encode/decode (`1 MiB` / `1.5 MiB`), counting sinks, GCM tag tamper, version/AAD/bounds validation | 15 |
| `tests/test_s5_cbom.py` | CycloneDX 1.6 CBOM generation (`mk_pqcbom.generate`), CNSA 2.0 / FIPS / PCI-DSS 4.0 mappings, `include_classical` flag, JSON roundtrip | 22 |
| `tests/test_s6_composite_kem.py` | Composite KEM ID 35 (`multi_key_combine`, `composite_encrypt`, `composite_decrypt`), AES-256-KW tamper & wrong-recipient rejection, ACVP KAT integration | 18 |
| `tests/test_s7_keygen.py` | ML-KEM-768/1024, X25519/X448, composite ID 35/36 keypair sizes, seed/pk derivation consistency, ML-KEM-1024 ACVP decapsulation KATs | 18 |
| `tests/test_s8_signatures.py` | ML-DSA-65/87, SLH-DSA (IDs 32/33/34), composite ID 30 sign/verify roundtrips, single-bit tamper & wrong-key/length negative tests | 16 |
| **Total** | | **168 passed (0 failed, 0 skipped with local vector cache)** |

## Coverage & Scope Boundaries

- **Line Coverage**: `92%` (`661` statements, `55` missed).
- **Branch+Line Coverage**: `88%` (`222` branches, `44` partial).
- **What is NOT covered**: Full OpenPGP transferable key/message packet parsing beyond PKESK ID 35, composite signature ID 30, and SEIPD v2; end-to-end composite KEM ID 36 (`X448 || ML-KEM-1024`) `encrypt`/`decrypt` (only ID 36 keygen and `ml_kem_1024_decapsulate` are shipped in `v0.1.0`); ML-KEM-512 and ML-DSA-44.
