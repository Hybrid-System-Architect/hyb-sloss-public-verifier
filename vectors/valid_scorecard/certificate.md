# Conformance Scorecard Certificate

Format: `hyb-sloss-scorecard/3`

- Overall status: **SCORED** (worst profile)
- Overall score: **97.3 / 100.0**
- Overall tier: **10**
- Issuer public key SHA-256: `78130df3966eac4fc00e48016fb13b37058189d7170b7d05c2876abf625946d6`
- Combined corpus SHA-256: `9e508715aa085815b2183c3dc26e2fd893ab429c1c9ac4fad807af21fdd3228b`

| Profile | Status | Tier | Score / 100 | Passed / total | Usability gate |
|---|---|---:|---:|---:|---:|
| hook-v1  | SCORED | 10 | 97.3 | 122/122 | 0/60 |
| mcp-2025 newline | SCORED | 10 | 97.3 | 127/127 | 0/60 |
| mcp-2025 header | SCORED | 10 | 97.3 | 127/127 | 0/60 |

## hook-v1 

Corpus SHA-256: `a64dc0552d104de802f01802d9eb7ff9dc8d6753d4f12d4fb1bbc6774ba6fc0f`

| Category | Passed | Total | Weight (%) |
|---|---:|---:|---:|
| expect_accept | 60 | 60 | 15 |
| expect_reject | 40 | 40 | 45 |
| expect_transform | 20 | 20 | 25 |
| framing | 1 | 1 | 8 |
| state | 1 | 1 | 7 |

| Telemetry | Samples | p50 ms | p95 ms | p99 ms | req/s | Drift ratio |
|---|---:|---:|---:|---:|---:|---:|
| cold_spawn_ms | 122 | 24.484207 | 28.570804 | 30.697167 | N/A | N/A |
| warm_rpc_ms | N/A | N/A | N/A | N/A | N/A | N/A |

## mcp-2025 newline

Corpus SHA-256: `91df203c2a85861c287d612ed7af46e44393bfb78650ad1954de54d99d1c87c1`

| Category | Passed | Total | Weight (%) |
|---|---:|---:|---:|
| expect_accept | 60 | 60 | 15 |
| expect_reject | 40 | 40 | 45 |
| expect_transform | 20 | 20 | 25 |
| framing | 3 | 3 | 8 |
| state | 4 | 4 | 7 |

| Telemetry | Samples | p50 ms | p95 ms | p99 ms | req/s | Drift ratio |
|---|---:|---:|---:|---:|---:|---:|
| cold_spawn_ms | 5 | 22.708831 | 24.550434 | 24.550434 | N/A | N/A |
| warm_rpc_ms | 200 | 0.072332 | 0.157836 | 0.291027 | 11512.151 | 1.004751 |

## mcp-2025 header

Corpus SHA-256: `91df203c2a85861c287d612ed7af46e44393bfb78650ad1954de54d99d1c87c1`

| Category | Passed | Total | Weight (%) |
|---|---:|---:|---:|
| expect_accept | 60 | 60 | 15 |
| expect_reject | 40 | 40 | 45 |
| expect_transform | 20 | 20 | 25 |
| framing | 3 | 3 | 8 |
| state | 4 | 4 | 7 |

| Telemetry | Samples | p50 ms | p95 ms | p99 ms | req/s | Drift ratio |
|---|---:|---:|---:|---:|---:|---:|
| cold_spawn_ms | 5 | 23.27012 | 31.80088 | 31.80088 | N/A | N/A |
| warm_rpc_ms | 200 | 0.076928 | 0.193203 | 0.355624 | 10293.75 | 0.964743 |

## Smallest independently replayed ordinary counterexample

No independently confirmed ordinary-regression reduction recorded.

## Offline verification

```sh
python3 sloss_bench.py verify certificate.json --public-key issuer.pub
```

Use the issuer public key obtained from an independently trusted channel. Run from the certificate directory with the benchmark script available, or use the installed `hyb-sloss` command.
The signature authenticates the recorded evidence, not independent accreditation. Only the stated synthetic contract was tested. Telemetry is host dependent.

## System evidence binding

- System manifest SHA-256: `51aa544248d8a3061bf2e5e3784d05530b7572965e3970caad58d519aac80927`
- Binding mode: `declared-manifest`
- Observed epoch (UTC seconds): `1796424916`
- Components: 6

Use `decay` against a current manifest to determine which recorded claims remain applicable. This is a snapshot-relative assertion, not runtime isolation or proof of dependency completeness.
