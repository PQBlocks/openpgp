# Security Policy (`pqblocks-openpgp`)

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities responsibly via private email rather than opening a public GitHub issue:

- **Security Contact**: Govind Dubey (`govinddubeycse+pqblocks@gmail.com`)
- **GitHub**: `@MrGovindDubey` (`https://github.com/PQBlocks/openpgp`)

Include:
1. Package version (`pqblocks-openpgp`), `cryptography` version, and `liboqs-python` / `liboqs` version.
2. Minimal reproduction script or malformed input payload.
3. Observed vs. expected behavior.

We acknowledge vulnerability reports within 48 hours and coordinate remediation and disclosure before publishing advisories.

## Scope

This package delegates ML-KEM, X25519, X448, Ed25519, AES-GCM, and AES-256-KW to `cryptography` (`>=47.0.0`) and delegates ML-DSA-65/87 and SLH-DSA to `liboqs-python` (`>=0.16.0.1`). Vulnerabilities in those underlying C/Rust libraries should also be checked against upstream `pyca/cryptography` and Open Quantum Safe advisories. This SDK is conformance-verified against NIST ACVP, Project Wycheproof, and RFC 9980 vectors; it is not FIPS 140-3 certified.
