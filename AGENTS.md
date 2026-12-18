# Agent Integration Guide (`pqblocks-openpgp`)

Guidelines for automated agents and AI coding assistants working with `pqblocks-openpgp`.

## Scope & Imports

- Distribution name: `pqblocks-openpgp`
- Python import root: `pqblocks_openpgp`
- CLI command: `pqblocks-openpgp` (or `python3 -m pqblocks_openpgp`)

Always import from `pqblocks_openpgp` or its documented submodules (`ml_kem_768`, `keygen`, `composite_kem`, `serialization`, `signatures`, `streaming`, `mk_pqcbom`, `cli`):

```python
from pqblocks_openpgp import (
    composite_decrypt,
    composite_encrypt,
    composite_keypair_id35,
    ml_kem_768_decapsulate,
    ml_kem_768_encapsulate,
    ml_kem_768_keypair,
)

recipient_pk, recipient_sk = composite_keypair_id35()
session_key = b"\x01" * 32
envelope = composite_encrypt(recipient_pk, session_key)
assert composite_decrypt(recipient_sk, envelope) == session_key
```

## Engineering Rules

1. **Delegate all cryptographic math**: Use `cryptography>=47.0.0` (ML-KEM, X25519/X448, Ed25519, AES-GCM, AES-256-KW) and `liboqs-python>=0.16.0.1` (ML-DSA-65/87, SLH-DSA). Never implement lattice, hash-tree, or block-cipher arithmetic in Python.
2. **Enforce exact byte contracts**:
   - ML-KEM-768: `ek=1184`, `dk=64` (seed `d||z`), `ct=1088`, `ss=32`
   - ML-KEM-1024: `ek=1568`, `dk=64` (seed `d||z`), `ct=1568`, `ss=32`
   - Composite ID 35: `pk=1216` (`32 || 1184`), `sk=96` (`32 || 64`)
   - Composite ID 36: `pk=1624` (`56 || 1568`), `sk=120` (`56 || 64`)
   - ML-DSA-65: `pk=1952`, `sk=4032`, `sig=3309`
   - ML-DSA-87: `pk=2592`, `sk=4896`, `sig=4627`
   - SLH-DSA `param_id` in `{32, 33, 34}` only
   - Composite Signature ID 30: `sig=3373` (`64 || 3309`)
3. **Never silence verification errors**: `*_verify` returns `bool` (never `True` on single-component tamper or length mismatch); `composite_decrypt` raises `InvalidUnwrap` or `ValueError` on corrupted ciphertexts or wrong keys.
4. **External vectors**: Official NIST ACVP and Project Wycheproof tests load from `~/.cache/pqc-vectors/` (or `PQC_VECTORS_DIR`) and skip via `pytest.skip` when absent on fresh CI runners.
5. **No overclaiming**: This package is conformance-verified, not FIPS 140-3 certified. Keep `v0.1.0` scope boundaries accurate (no ML-KEM-512, no ML-DSA-44, no ID 36 `encrypt`/`decrypt`).

## Test Execution

```bash
PYTHONPATH=src pytest -v
```
