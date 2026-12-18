# Benchmarks (`pqblocks-openpgp`)

## Setup

Single-threaded wall-clock measurements using Python `time.perf_counter()` on `x86_64` Linux (`Python 3.13.14`, `cryptography==51.0.1`, `liboqs-python==0.17.0` / `liboqs 0.16.0`), `100` repetitions (`20` for SLH-DSA keygen, `50` for `1 MiB` SEIPD v2) after 1 warmup call.

## Results

### ML-KEM & Composite KEM ID 35

| Operation | Median Latency (ms) | p99 Latency (ms) | Median Throughput (ops/s) |
|---|---|---|---|
| `ml_kem_768_keypair()` | `0.120` | `0.176` | `8,318` |
| `ml_kem_768_encapsulate(ek)` | `0.041` | `0.090` | `24,300` |
| `ml_kem_768_decapsulate(dk, ct)` | `0.127` | `0.172` | `7,903` |
| `ml_kem_1024_keypair()` | `0.177` | `0.221` | `5,644` |
| `composite_encrypt(pk, session_key)` (ID 35) | `0.117` | `0.144` | `8,573` |
| `composite_decrypt(sk, pkesk)` (ID 35) | `0.206` | `0.413` | `4,850` |

### ML-DSA-65 & SLH-DSA (`1 KiB` payload / keygen)

| Operation | Median Latency (ms) | p99 Latency (ms) | Median Throughput (ops/s) |
|---|---|---|---|
| `ml_dsa_65_keypair()` | `0.048` | `0.086` | `21,038` |
| `ml_dsa_65_sign(1 KiB, sk)` | `0.105` | `0.360` | `9,534` |
| `ml_dsa_65_verify(sig, 1 KiB, pk)` | `0.050` | `0.084` | `20,075` |
| `slh_dsa_keypair(32)` (`SHAKE-128s`) | `130.37` | `134.46` | `7.7` |

### Composite Signature ID 30 (`Ed25519 || ML-DSA-65`) Across Payload Sizes

| Payload | Sign Median (ms) | Sign ops/s | Verify Median (ms) | Verify ops/s |
|---|---|---|---|---|
| `64 B` | `0.145` | `6,887` | `0.160` | `6,241` |
| `1 KiB` | `0.166` | `6,027` | `0.168` | `5,970` |
| `64 KiB` | `0.474` | `2,110` | `0.377` | `2,654` |
| `1 MiB` | `5.102` | `196` | `3.726` | `268` |

### Streaming SEIPD v2 (`1 MiB` payload)

| Operation | Median Latency (ms) | p99 Latency (ms) | Median Throughput (ops/s) |
|---|---|---|---|
| `SeipdEncoder` (`1 MiB`) | `1.290` | `1.442` | `775` |
| `SeipdDecoder` (`1 MiB`) | `1.408` | `1.498` | `710` |

## Losing Cases & Scope Boundaries

- **SLH-DSA Key Generation**: Hash-based `SLH-DSA-SHAKE-128s` (`param_id=32`) key generation takes `~130.4 ms` (`7.7 ops/s`), orders of magnitude slower than lattice-based `ML-DSA-65` (`0.048 ms`). Use ML-DSA where key rotation throughput is critical, and SLH-DSA where stateless hash-based assumptions are required.
- **Not Included in v0.1.0**: ML-KEM-512, ML-DSA-44, `ml_kem_1024_encapsulate`, and Composite KEM ID 36 (`X448 || ML-KEM-1024`) `encrypt`/`decrypt` are not shipped.
- **Not Measured**: Multi-threaded contention across processes and end-to-end network transport latency are not measured here.
