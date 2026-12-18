"""pqblocks-openpgp SDK package.

Post-Quantum OpenPGP operations per RFC 9980 and NIST FIPS 203/204/205.
"""

from __future__ import annotations

import importlib

__version__ = "0.1.0"

_LAZY_IMPORTS = {
    "ALG_ID_35": "pqblocks_openpgp.composite_kem",
    "DOM_SEP": "pqblocks_openpgp.composite_kem",
    "CompositeKemID35Sizes": "pqblocks_openpgp.composite_kem",
    "composite_decrypt": "pqblocks_openpgp.composite_kem",
    "composite_encrypt": "pqblocks_openpgp.composite_kem",
    "multi_key_combine": "pqblocks_openpgp.composite_kem",
    "composite_keypair_id35": "pqblocks_openpgp.keygen",
    "composite_keypair_id36": "pqblocks_openpgp.keygen",
    "ml_kem_1024_decapsulate": "pqblocks_openpgp.keygen",
    "ml_kem_1024_keypair": "pqblocks_openpgp.keygen",
    "x25519_keypair": "pqblocks_openpgp.keygen",
    "x448_keypair": "pqblocks_openpgp.keygen",
    "CT_BYTES": "pqblocks_openpgp.ml_kem_768",
    "DK_BYTES": "pqblocks_openpgp.ml_kem_768",
    "EK_BYTES": "pqblocks_openpgp.ml_kem_768",
    "SS_BYTES": "pqblocks_openpgp.ml_kem_768",
    "ml_kem_768_decapsulate": "pqblocks_openpgp.ml_kem_768",
    "ml_kem_768_encapsulate": "pqblocks_openpgp.ml_kem_768",
    "ml_kem_768_keypair": "pqblocks_openpgp.ml_kem_768",
    "COMPOSITE_SIG_ID30_SIZES": "pqblocks_openpgp.serialization",
    "PKESK_ID35_SIZES": "pqblocks_openpgp.serialization",
    "deserialize_composite_signature_id30": "pqblocks_openpgp.serialization",
    "deserialize_pkesk_id35": "pqblocks_openpgp.serialization",
    "serialize_composite_signature_id30": "pqblocks_openpgp.serialization",
    "serialize_pkesk_id35": "pqblocks_openpgp.serialization",
    "InvalidTagError": "pqblocks_openpgp.streaming",
    "SeipdDecoder": "pqblocks_openpgp.streaming",
    "SeipdEncoder": "pqblocks_openpgp.streaming",
    "ML_DSA_65_PK_LEN": "pqblocks_openpgp.signatures",
    "ML_DSA_65_SIG_LEN": "pqblocks_openpgp.signatures",
    "ML_DSA_87_PK_LEN": "pqblocks_openpgp.signatures",
    "ML_DSA_87_SIG_LEN": "pqblocks_openpgp.signatures",
    "SLH_DSA_PARAMS": "pqblocks_openpgp.signatures",
    "composite_sign": "pqblocks_openpgp.signatures",
    "composite_verify": "pqblocks_openpgp.signatures",
    "ml_dsa_65_keypair": "pqblocks_openpgp.signatures",
    "ml_dsa_65_sign": "pqblocks_openpgp.signatures",
    "ml_dsa_65_verify": "pqblocks_openpgp.signatures",
    "ml_dsa_87_keypair": "pqblocks_openpgp.signatures",
    "ml_dsa_87_sign": "pqblocks_openpgp.signatures",
    "ml_dsa_87_verify": "pqblocks_openpgp.signatures",
    "slh_dsa_keypair": "pqblocks_openpgp.signatures",
    "slh_dsa_sign": "pqblocks_openpgp.signatures",
    "slh_dsa_verify": "pqblocks_openpgp.signatures",
}

_SUBMODULES = {
    "cli",
    "composite_kem",
    "keygen",
    "mk_pqcbom",
    "ml_kem_768",
    "serialization",
    "signatures",
    "streaming",
}


def __getattr__(name: str):
    mod_name = _LAZY_IMPORTS.get(name)
    if mod_name is not None:
        mod = importlib.import_module(mod_name)
        return getattr(mod, name)
    if name in _SUBMODULES:
        return importlib.import_module(f"pqblocks_openpgp.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = ["__version__", *_LAZY_IMPORTS.keys(), "mk_pqcbom"]
