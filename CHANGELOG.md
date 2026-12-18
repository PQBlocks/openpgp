# Changelog

All notable changes to `pqblocks-openpgp` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-18

### Added

- NIST FIPS 203 primitives via `cryptography`: `ml_kem_768_keypair`, `ml_kem_768_encapsulate`, `ml_kem_768_decapsulate`, `ml_kem_1024_keypair`, and `ml_kem_1024_decapsulate`.
- Classical key generation via `cryptography`: `x25519_keypair` and `x448_keypair`, plus RFC 9980 composite keypairs `composite_keypair_id35` and `composite_keypair_id36`.
- RFC 9980 §4.2 Composite KEM ID 35 (`composite_encrypt`, `composite_decrypt`, `multi_key_combine`) using SHA3-256 KDF and RFC 3394 AES-256-KW.
- NIST FIPS 204 & 205 primitives via `liboqs-python`: ML-DSA-65/87 (`ml_dsa_65_*`, `ml_dsa_87_*`), SLH-DSA parameter IDs `32`, `33`, `34` (`slh_dsa_*`), and RFC 9980 §5.2.3 Composite Signature ID 30 (`composite_sign`, `composite_verify`).
- RFC 9980 wire serialization (`serialize_pkesk_id35`, `deserialize_pkesk_id35`, `serialize_composite_signature_id30`, `deserialize_composite_signature_id30`).
- Streaming RFC 9580 §5.13 SEIPD v2 AES-256-GCM encoder and decoder (`SeipdEncoder`, `SeipdDecoder`, `InvalidTagError`).
- CycloneDX 1.6 CBOM compliance generator (`mk_pqcbom.generate`) mapped to CNSA 2.0, FIPS 203/204/205, and PCI-DSS 4.0.
- CLI entry point `pqblocks-openpgp` (`compliance --check=cnsa2.0,fips203`, `--help`, `--version`) and `bin/pqblocks-openpgp` launcher shim.
- Comprehensive test suite (168 pytest items) covering NIST ACVP FIPS 203/204/205 and Project Wycheproof ML-DSA-65/87 verification vectors.
