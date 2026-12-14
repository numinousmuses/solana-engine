# `BENCHMARKS.md` — Performance Scorecard

All measurements are collected locally on the **same machine** (**Apple M5 Pro, 18 cores, 48 GiB RAM, `arm64-apple-darwin25.6.0`, Apple Clang 21.0.0 `-O3 -mcpu=native -flto`, `rustc 1.100.1 --release`**).

> **Strict Measurement Policy**: No headline claims from papers/blogs are substituted for local measurements. Every number below is produced by a reproducible local command and reports median + distribution / uncertainty. Where a competitor subsystem cannot compile natively on macOS (e.g., Linux `AF_XDP` or `io_uring`), it is explicitly marked `N/A (Linux-only)` rather than estimated.

## Master Scorecard

| Component | Primary Metrics | Agave (Local) | Firedancer (Local) | `solana-engine` (C++23) | vs Agave | vs Firedancer | Correctness |
|---|---|---:|---:|---:|---:|---:|---|
| **1. sBPF Compiler & VM** | Exec speed (MIPS / ns), JIT compile (µs) | *pending* | *pending* | *pending* | — | — | Pending |
| **2. Accounts Database** | Reads/s, Writes/s, p50/p99 lat, RAM | *pending* | *pending* | *pending* | — | — | Pending |
| **3. Parallel Scheduler** | Contended TPS, scheduling ns/tx | *pending* | *pending* | *pending* | — | — | Pending |
| **4. Transaction Execution** | TPS, exec latency, cycles/tx | *pending* | *pending* | *pending* | — | — | Pending |
| **5. Block Replay** | Slots/s, TPS, median/p99 replay lat | *pending* | *pending* | *pending* | — | — | Pending |
| **6. Block Production** | Block fee value, build lat, CU util | *pending* | *pending* | *pending* | — | — | Pending |
| **7. Shred Processing** | Shreds/s, RS GB/s, reconstruct lat | *pending* | *pending* | *pending* | — | — | Pending |
| **8. Networking** | Pkts/s, Gbps, tail latency | *pending* | *pending* | *pending* | — | — | Pending |

Machine-readable JSON/CSV outputs are saved under `results/`.
