"""Example: ML-KEM-768 and Composite KEM ID 35 (X25519 + ML-KEM-768) roundtrips."""

from pqblocks_openpgp.composite_kem import composite_decrypt, composite_encrypt
from pqblocks_openpgp.keygen import composite_keypair_id35
from pqblocks_openpgp.ml_kem_768 import (
    ml_kem_768_decapsulate,
    ml_kem_768_encapsulate,
    ml_kem_768_keypair,
)


def run_kem_example() -> None:
    ek, dk = ml_kem_768_keypair()
    ct, ss = ml_kem_768_encapsulate(ek)
    assert ml_kem_768_decapsulate(dk, ct) == ss

    pk_comp, sk_comp = composite_keypair_id35()
    session_key = b"\x01" * 32
    envelope = composite_encrypt(pk_comp, session_key)
    assert composite_decrypt(sk_comp, envelope) == session_key
    print("OK")


if __name__ == "__main__":
    run_kem_example()
