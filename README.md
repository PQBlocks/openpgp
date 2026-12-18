# pqblocks-openpgp

[![Status: Stable](https://img.shields.io/badge/status-Stable-059669.svg)](https://pqblocks.github.io)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python: >=3.10](https://img.shields.io/badge/python-%3E%3D3.10-3776ab.svg)](pyproject.toml)
[![CI](https://github.com/PQBlocks/openpgp/actions/workflows/ci.yml/badge.svg)](https://github.com/PQBlocks/openpgp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pqblocks-openpgp.svg)](https://pypi.org/project/pqblocks-openpgp/)
[![Docs](https://img.shields.io/badge/docs-pqblocks.github.io-0f172a.svg)](https://pqblocks.github.io/packages/openpgp/)

Post-quantum OpenPGP SDK implementing **RFC 9980** composite KEM (`ID 35`: X25519 + ML-KEM-768) and composite signatures (`ID 30`: Ed25519 + ML-DSA-65), standalone **FIPS 203** (ML-KEM-768/1024), **FIPS 204** (ML-DSA-65/87), **FIPS 205** (SLH-DSA), streaming **RFC 9580 SEIPD v2**, and CycloneDX 1.6 CBOM generation.

> [!NOTE]
> `pqblocks-openpgp` delegates ML-KEM-768/1024, X25519/X448, Ed25519, AES-GCM, and AES-256-KW to [`cryptography`](https://cryptography.io/) (`>=47.0.0`), and delegates ML-DSA-65/87 and SLH-DSA (`IDs 32/33/34`) to [`liboqs-python`](https://github.com/open-quantum-safe/liboqs-python) (`>=0.16.0.1`). This package is conformance-verified against NIST ACVP, Project Wycheproof, and RFC 9980 vectors; it is not FIPS 140-3 certified.

## Installation

**PyPI:** [https://pypi.org/project/pqblocks-openpgp/](https://pypi.org/project/pqblocks-openpgp/) · **Docs:** [https://pqblocks.github.io/packages/openpgp/](https://pqblocks.github.io/packages/openpgp/)

```bash
pip install pqblocks-openpgp
```

Requires Python `>=3.10`, `cryptography>=47.0.0`, and `liboqs-python>=0.16.0.1`.

## Quickstart

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqblocks_openpgp import (
    SeipdDecoder,
    SeipdEncoder,
    composite_decrypt,
    composite_encrypt,
    composite_keypair_id35,
    composite_sign,
    composite_verify,
    mk_pqcbom,
    ml_dsa_65_keypair,
)

# 1. RFC 9980 Composite KEM ID 35 (X25519 || ML-KEM-768)
pk_kem, sk_kem = composite_keypair_id35()
session_key = b"\x01" * 32
pkesk = composite_encrypt(pk_kem, session_key)
assert composite_decrypt(sk_kem, pkesk) == session_key

# 2. RFC 9580 SEIPD v2 streaming encryption with the recovered session key
enc = SeipdEncoder(session_key)
enc.update(b"post-quantum OpenPGP payload")
seipd_packet = enc.finalize()
dec = SeipdDecoder(session_key)
dec.update(seipd_packet)
assert dec.finalize() == b"post-quantum OpenPGP payload"

# 3. RFC 9980 Composite Signature ID 30 (Ed25519 || ML-DSA-65)
sk_ed = Ed25519PrivateKey.generate()
pk_ed = sk_ed.public_key().public_bytes_raw()
pk_ml, sk_ml = ml_dsa_65_keypair()
sig = composite_sign(b"release manifest", sk_ed, sk_ml)
assert composite_verify(b"release manifest", sig, pk_ed, pk_ml) is True

# 4. CycloneDX 1.6 CBOM inventory
cbom = mk_pqcbom.generate()
assert cbom["bomFormat"] == "CycloneDX"
print(f"pqblocks-openpgp OK: pkesk={len(pkesk)}B sig={len(sig)}B components={len(cbom['components'])}")
```

## Architecture

### Component & Data Flow

```mermaid
flowchart TD
    A["Caller / OpenPGP Tooling"] --> B["Composite & Packet Layer (ID 35 / ID 30 / SEIPD v2)"]
    B --> C["RFC 9980 Key Combiner (SHA3-256 + AES-256-KW)"]
    B --> D["PKESK & Signature Serializer"]
    C --> E["cryptography (ML-KEM-768/1024, X25519/X448, Ed25519, AES-GCM)"]
    B --> F["liboqs-python (ML-DSA-65/87, SLH-DSA IDs 32/33/34)"]
    A --> G["CBOM & CLI Gate (mk_pqcbom / pqblocks-openpgp)"]
    G --> H["CycloneDX 1.6 Inventory (CNSA 2.0 / FIPS / PCI-DSS 4.0)"]
```

### Composite KEM ID 35 Exchange

```mermaid
sequenceDiagram
    participant Recipient as "Recipient (ID 35 Keypair)"
    participant Sender as "Sender (composite_encrypt)"
    participant Combiner as "multi_key_combine (SHA3-256)"
    participant AESKW as "AES-256-KW (RFC 3394)"

    Recipient-->>Sender: "composite_pk (1216 B: X25519 32 B || ML-KEM-768 1184 B)"
    Sender->>Sender: "Ephemeral X25519 + ML-KEM-768.Encaps"
    Sender->>Combiner: "mlkem_ss || ecdh_ss || ecdh_ct || recipient_x25519_pk || algId || domSep"
    Combiner-->>Sender: "KEK (32 B)"
    Sender->>AESKW: "Wrap 32 B session_key under KEK"
    AESKW-->>Recipient: "PKESK envelope (ecdh_ct || mlkem_ct || len(C) || C)"
    alt "Authentic PKESK & matching sk"
        Recipient->>AESKW: "Unwrap session_key with derived KEK"
        AESKW-->>Recipient: "Recovered 32 B session_key"
    else "Tampered ciphertext or wrong secret key"
        Recipient->>AESKW: "Implicit ML-KEM rejection -> wrong KEK"
        AESKW-->>Recipient: "InvalidUnwrap / ValueError"
    end
```

## CLI Usage (`pqblocks-openpgp`)

```bash
# Verify FIPS 203 and CNSA 2.0 backend availability and CBOM policy
pqblocks-openpgp compliance --check=cnsa2.0,fips203

# Show help or version
pqblocks-openpgp --help
pqblocks-openpgp --version
```

Exit codes:
- `0` — Requested checks succeeded or help/version displayed.
- `2` — Usage error (missing `--check`), empty/unknown check name, or unavailable cryptographic backend.

## Public API Summary

| Symbol | Role |
|---|---|
| `ml_kem_768_keypair()`, `ml_kem_768_encapsulate(ek)`, `ml_kem_768_decapsulate(dk, ct)` | FIPS 203 ML-KEM-768 operations (`ek=1184 B`, `dk=64 B` seed `d\|\|z`, `ct=1088 B`, `ss=32 B`). |
| `ml_kem_1024_keypair()`, `ml_kem_1024_decapsulate(dk, ct)` | FIPS 203 ML-KEM-1024 keygen (`ek=1568 B`, `dk=64 B` seed) and decapsulation (`ct=1568 B`). |
| `x25519_keypair()`, `x448_keypair()` | RFC 7748 classical ECDH keypairs (`32 B` / `56 B`). |
| `composite_keypair_id35()`, `composite_keypair_id36()` | RFC 9980 composite keypairs (`ID 35: 1216 B pk / 96 B sk`; `ID 36: 1624 B pk / 120 B sk`). |
| `composite_encrypt(pk, session_key)`, `composite_decrypt(sk, pkesk)` | RFC 9980 §4.2 ID 35 composite PKESK wrap/unwrap using SHA3-256 `multi_key_combine` + AES-256-KW. |
| `ml_dsa_65_keypair()`, `ml_dsa_65_sign(msg, sk)`, `ml_dsa_65_verify(sig, msg, pk)` | FIPS 204 ML-DSA-65 (`pk=1952 B`, `sk=4032 B`, `sig=3309 B`). |
| `ml_dsa_87_keypair()`, `ml_dsa_87_sign(msg, sk)`, `ml_dsa_87_verify(sig, msg, pk)` | FIPS 204 ML-DSA-87 (`pk=2592 B`, `sk=4896 B`, `sig=4627 B`). |
| `slh_dsa_keypair(param_id)`, `slh_dsa_sign(param_id, msg, sk)`, `slh_dsa_verify(param_id, sig, msg, pk)` | FIPS 205 SLH-DSA for RFC 9980 parameter IDs `32` (`SHAKE-128s`), `33` (`SHA2-128s`), `34` (`SHAKE-256s`). |
| `composite_sign(msg, sk_ed25519, sk_mldsa)`, `composite_verify(msg, sig_bytes, pk_ed25519, pk_mldsa)` | RFC 9980 §5.2.3 ID 30 composite signatures (`64 B Ed25519 \|\| 3309 B ML-DSA-65 = 3373 B`). |
| `serialize_pkesk_id35(...)`, `deserialize_pkesk_id35(...)` | Wire serialization for ID 35 PKESK fields. |
| `serialize_composite_signature_id30(...)`, `deserialize_composite_signature_id30(...)` | Wire serialization for ID 30 composite signatures. |
| `SeipdEncoder`, `SeipdDecoder`, `InvalidTagError` | Streaming RFC 9580 §5.13 SEIPD v2 AES-256-GCM encoder/decoder (`chunk_size <= 64 KiB`, `MAX_SEIPD_PAYLOAD = 100 MiB`). |
| `mk_pqcbom.generate(include_classical=True)` | Generate CycloneDX 1.6 CBOM mapped to CNSA 2.0, FIPS 203/204/205, and PCI-DSS 4.0. |

## Verification & Benchmarks

- **Test suite**: `168 passed` (`0 failed`, `0 skipped`), `92%` line coverage (`661` statements, `55` missed), covering NIST ACVP `ML-KEM-encapDecap-FIPS203-tr1` (30 seed decapsulation cases), `ML-DSA-sigVer-FIPS204`, `SLH-DSA-sigVer-FIPS205`, and 437 Project Wycheproof ML-DSA-65/87 verify vectors. See [TESTING.md](TESTING.md) and [VERIFICATION_REPORT.md](VERIFICATION_REPORT.md).
- **Performance**: Composite ID 30 signs at `~6,027 ops/s` (`1 KiB`) and `~196 ops/s` (`1 MiB`), and SEIPD v2 encodes `1 MiB` in `1.29 ms` median (`775 ops/s`). See [BENCHMARKS.md](BENCHMARKS.md).

## Limitations

- Full OpenPGP packet parsing/keyring management outside PKESK ID 35, composite signature ID 30, and SEIPD v2 streams is out of scope for v0.1.0.
- `ml_kem_1024_encapsulate` and composite KEM ID 36 (`X448 || ML-KEM-1024`) encrypt/decrypt envelopes are not shipped in v0.1.0 (only ID 36 keypair generation and `ml_kem_1024_decapsulate` are provided).
- ML-KEM-512 and ML-DSA-44 are not included in the v0.1.0 API.

## Maintainer & License

- **Author / Maintainer**: Govind Dubey (`@MrGovindDubey`, `govinddubeycse+pqblocks@gmail.com`)
- **Organization**: [PQBlocks](https://pqblocks.github.io)
- **License**: [Apache-2.0](LICENSE) (see [NOTICE](NOTICE))
