"""mk_pqcbom: CycloneDX 1.6 CBOM compliance inventory for CNSA 2.0 / FIPS / PCI-DSS 4.0."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

_SDK_VENDOR = "pqblocks"
_SDK_NAME = "pqblocks-openpgp"
_SDK_VERSION = "0.1.0"
_CBOM_SPEC_VERSION = "1.6"
_CBOM_FORMAT = "CycloneDX"

_ALGO_INVENTORY = (
    {
        "ref": "ml-kem-768",
        "name": "ML-KEM-768",
        "category": "KEM",
        "standard": "FIPS 203",
        "cns_a2_0": "approved",
        "pci_dss_4_0": "compliant",
        "nist_quantum_security_level": 3,
        "primitive": "KEM",
        "security_strength_bits": 192,
        "execution_env": "python3 + cryptography>=47.0.0",
    },
    {
        "ref": "x25519",
        "name": "X25519",
        "category": "ECDH",
        "standard": "RFC 7748",
        "cns_a2_0": "not-approved",
        "pci_dss_4_0": "legacy",
        "nist_quantum_security_level": 0,
        "primitive": "ECDH",
        "execution_env": "python3 + cryptography>=47.0.0",
    },
    {
        "ref": "mldsa-65",
        "name": "ML-DSA-65",
        "category": "signature",
        "standard": "FIPS 204",
        "cns_a2_0": "approved",
        "pci_dss_4_0": "compliant",
        "nist_quantum_security_level": 3,
        "primitive": "signature",
        "signature_bytes": 3309,
        "execution_env": "python3 + liboqs-python>=0.16.0.1",
    },
    {
        "ref": "ed25519",
        "name": "Ed25519",
        "category": "signature",
        "standard": "RFC 8032",
        "cns_a2_0": "not-approved",
        "pci_dss_4_0": "legacy",
        "nist_quantum_security_level": 0,
        "primitive": "signature",
        "execution_env": "python3 + cryptography>=47.0.0",
    },
    {
        "ref": "slhdsa-sha2-128s",
        "name": "SLH-DSA-SHA2-128s",
        "category": "signature",
        "standard": "FIPS 205",
        "cns_a2_0": "approved",
        "pci_dss_4_0": "compliant",
        "nist_quantum_security_level": 2,
        "primitive": "hash-based-signature",
        "signature_bytes": 7856,
        "execution_env": "python3 + liboqs-python>=0.16.0.1",
    },
)


def generate(include_classical: bool = True) -> dict[str, Any]:
    """Generate a CycloneDX 1.6 CBOM compliance inventory for CNSA 2.0 / PCI-DSS 4.0 reporting."""
    if not isinstance(include_classical, bool):
        raise TypeError(
            f"include_classical must be bool, got {type(include_classical).__name__}"
        )

    selected = (
        _ALGO_INVENTORY
        if include_classical
        else tuple(a for a in _ALGO_INVENTORY if a["cns_a2_0"] == "approved")
    )

    bom: dict[str, Any] = {
        "bomFormat": _CBOM_FORMAT,
        "specVersion": _CBOM_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "tools": [
                {
                    "vendor": _SDK_VENDOR,
                    "name": _SDK_NAME,
                    "version": _SDK_VERSION,
                }
            ],
            "component": {
                "type": "application",
                "name": _SDK_NAME,
                "version": _SDK_VERSION,
            },
        },
        "components": [],
    }

    for entry in selected:
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": entry["ref"],
            "name": entry["name"],
            "version": entry["standard"],
            "properties": [
                {"name": "cnsa2.0", "value": entry["cns_a2_0"]},
                {"name": "pci-dss-4.0", "value": entry["pci_dss_4_0"]},
                {"name": "standard", "value": entry["standard"]},
                {
                    "name": "nist-quantum-security-level",
                    "value": str(entry["nist_quantum_security_level"]),
                },
                {"name": "primitive", "value": entry["primitive"]},
            ],
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": entry["primitive"],
                    "parameterSetIdentifier": entry["name"],
                    "executionEnvironment": entry["execution_env"],
                    "mode": "keymatch" if entry["category"] == "KEM" else "signver",
                    "nistQuantumSecurityLevel": entry["nist_quantum_security_level"],
                },
            },
        }

        if "security_strength_bits" in entry:
            component["properties"].append(
                {
                    "name": "security-strength-bits",
                    "value": str(entry["security_strength_bits"]),
                }
            )
        if "signature_bytes" in entry:
            component["properties"].append(
                {"name": "signature-bytes", "value": str(entry["signature_bytes"])}
            )

        bom["components"].append(component)

    return bom
