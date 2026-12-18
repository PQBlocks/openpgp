# Evidence (`pqblocks-openpgp`)

## Primary Verification Sources

- **Test Suite**: `PYTHONPATH=src pytest -v` (`168 passed`, `0 failed`, `0 skipped` with `~/.cache/pqc-vectors/` populated).
- **Coverage**: `92%` line coverage (`661` statements, `55` missed) and `88%` combined branch+line coverage (`222` branches).
- **Official Vector Oracles**:
  - NIST ACVP `ML-KEM-encapDecap-FIPS203-tr1` (`15` ML-KEM-768 + `15` ML-KEM-1024 seed decapsulation vectors)
  - NIST ACVP `ML-DSA-sigVer-FIPS204` (pure external no-context ML-DSA-65 and ML-DSA-87)
  - NIST ACVP `SLH-DSA-sigVer-FIPS205` (pure external no-context IDs `32`, `33`, `34`)
  - Project Wycheproof `mldsa_65_verify_test` (`203` empty-context vectors) and `mldsa_87_verify_test` (`234` empty-context vectors)
  - RFC 9980 byte-length & wire-format anchors in `tests/fixtures/rfc9980_kat.json`

## Method-to-Code Map

| Capability | Implementation | Verification |
|---|---|---|
| ML-KEM-768 (`FIPS 203`) | `src/pqblocks_openpgp/ml_kem_768.py` | `tests/test_s1_core.py`, `tests/test_official_vectors.py` |
| ML-KEM-1024 / X25519 / X448 / ID 35 & 36 Keygen | `src/pqblocks_openpgp/keygen.py` | `tests/test_s7_keygen.py`, `tests/test_official_vectors.py` |
| Composite KEM ID 35 (`RFC 9980 §4.2`) | `src/pqblocks_openpgp/composite_kem.py` | `tests/test_s6_composite_kem.py` |
| PKESK & Composite Sig Serialization | `src/pqblocks_openpgp/serialization.py` | `tests/test_s3_serialization.py` |
| ML-DSA-65/87, SLH-DSA, Composite Sig ID 30 | `src/pqblocks_openpgp/signatures.py` | `tests/test_s8_signatures.py`, `tests/test_official_vectors.py` |
| Streaming SEIPD v2 (`RFC 9580 §5.13`) | `src/pqblocks_openpgp/streaming.py` | `tests/test_s4_streaming.py` |
| CycloneDX 1.6 CBOM Generator | `src/pqblocks_openpgp/mk_pqcbom.py` | `tests/test_s5_cbom.py` |
| CLI Compliance Gate | `src/pqblocks_openpgp/cli.py`, `bin/pqblocks-openpgp` | `tests/test_s2_cli.py` |

## Reproduction Commands

```bash
# Run full test suite with coverage
PYTHONPATH=src pytest -v --cov=pqblocks_openpgp --cov-branch --cov-report=term-missing

# Verify CLI help and compliance command
python3 -m pqblocks_openpgp --help
python3 -m pqblocks_openpgp compliance --check=cnsa2.0,fips203

# Run runnable examples
PYTHONPATH=src python3 examples/example_kem.py
PYTHONPATH=src python3 examples/example_sign.py
```

## Completeness Note

This release is conformance-verified against NIST ACVP, Project Wycheproof, and RFC 9980 test vectors; it is not FIPS 140-3 certified. Multi-hop network OpenPGP transport and full transferable keyring parsing are out of scope for `v0.1.0`.
