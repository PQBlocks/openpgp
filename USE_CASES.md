# Use Cases (`pqblocks-openpgp`)

```mermaid
sequenceDiagram
    participant User as "User / CI Pipeline"
    participant CLI as "CLI (pqblocks-openpgp)"
    participant Backend as "PQC Backends (cryptography + liboqs)"
    participant CBOM as "CBOM Generator (mk_pqcbom)"

    User->>CLI: "pqblocks-openpgp compliance --check=cnsa2.0,fips203"
    CLI->>Backend: "Verify ML-KEM-768/1024 and ML-DSA-65/87 availability"
    Backend-->>CLI: "Primitives enabled"
    CLI->>CBOM: "generate(include_classical=False)"
    CBOM-->>CLI: "CycloneDX 1.6 PQC inventory"
    CLI-->>User: "Exit code 0 (or 2 on missing backend / invalid check)"
```

## Use Case 1 — Hybrid OpenPGP Session Key Distribution (Composite KEM ID 35)

- **Scenario**: Enterprise secret distribution and encrypted backup pipelines moving off classical-only X25519 OpenPGP before harvest-now-decrypt-later threats materialize.
- **Solution**: Wrap the 32-byte AES-256 session key using `composite_keypair_id35()` and `composite_encrypt()` / `composite_decrypt()`, combining ephemeral X25519 and ML-KEM-768 via RFC 9980 §4.2 SHA3-256 `multi_key_combine` and RFC 3394 AES-256-KW.
- **Outcome**: Both classical X25519 and FIPS 203 ML-KEM-768 must be broken to recover the wrapped session key.

## Use Case 2 — Dual-Signed Software Release Artifacts (Composite Signature ID 30 + CBOM)

- **Scenario**: Release engineering pipelines requiring both classical Ed25519 compatibility and post-quantum ML-DSA-65 authentication alongside CycloneDX 1.6 cryptographic inventories.
- **Solution**: Sign release digests with `composite_sign(msg, sk_ed25519, sk_mldsa)` (`3373`-byte ID 30 signature) and verify with `composite_verify(...)`, then emit a CycloneDX 1.6 CBOM via `mk_pqcbom.generate()` mapped to CNSA 2.0, FIPS 203/204/205, and PCI-DSS 4.0.
- **Outcome**: Single-component tampering in either Ed25519 or ML-DSA-65 is rejected (`False`), and audit artifacts are machine-readable JSON.

## Use Case 3 — Streaming Encryption of Large Payloads (SEIPD v2)

- **Scenario**: Encrypting multi-megabyte archives or backup streams without buffering the full plaintext in memory.
- **Solution**: Stream chunks through `SeipdEncoder(key, chunk_size=65536).set_sink(out_fh)` and decrypt incrementally via `SeipdDecoder(key).set_sink(plain_fh)`.
- **Outcome**: Chunked AES-256-GCM encryption with 128-bit authentication tag verification (`InvalidTagError` on tamper).

## When to Pick Something Else

Choose another tool if you require full OpenPGP transferable key/keyring parsing, FIPS 140-3 validated module boundaries, ML-KEM-512 / ML-DSA-44, or end-to-end Composite KEM ID 36 (`X448 || ML-KEM-1024`) `encrypt`/`decrypt` in `v0.1.0`.
