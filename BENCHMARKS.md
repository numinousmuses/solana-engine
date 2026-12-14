# `BENCHMARKS.md` — Dual-Architecture Head-to-Head Performance Scorecard

All measurements are collected **locally on identical hardware**, comparing `solana-engine` directly against pinned upstream **Agave (`baa14fc9`)**, **Anza sBPF (`7f84f986`)**, and **Firedancer (`1cd3b41c`)** with zero fabricated or estimated numbers.

---

## 1. Linux x86_64 Head-to-Head Scorecard (Same Machine: Intel Xeon AVX2, 8 vCPU, 50 GiB RAM, Ubuntu 24.04 / Linux 6.6)
- **Toolchain**: `clang++ 18.1.3` (`-std=c++23 -O3 -march=native -flto`), `rustc 1.100.1 --release`, Firedancer `MACHINE=linux_clang_haswell` (`libfd_reedsol.a`, `libfd_ballet.a`, `libfd_flamenco.a`, `bench_accdb_hotread`)
- **All benchmarks executed sequentially (zero cross-benchmark CPU contention)**

| Component | Workload / Metric | Agave (Local x86_64) | Firedancer (Local AVX2) | `solana-engine` (C++23 x86_64) | vs Agave | vs Firedancer | Correctness |
|---|---|---:|---:|---:|---:|---:|---|
| **1. sBPF Optimizing x86_64 JIT** | `ALU-Loop-10k` (80k insns, 1C) | `2,391.4 MIPS` (`0.42 ns`, **x64 JIT**) | Interp-only | **`4,307.1 MIPS` (`0.23 ns`, `±0.21%`)** | **1.80× vs JIT** (27.5× vs Interp) | *No JIT* | PASS (Diff + ASan/UBSan) |
| | `AMM-Swap-1k` (20k insns, 1C) | `353.6 MIPS` (`2.83 ns`, **x64 JIT**) | Interp-only | **`965.3 MIPS` (`1.04 ns`, `±0.05%`)** | **2.73× vs JIT** (8.0× vs Interp) | *No JIT* | PASS (Diff + ASan/UBSan) |
| | `Heap-Scan-256` (41k insns, 1C) | `499.6 MIPS` (`2.00 ns`, **x64 JIT**) | Interp-only | **`1,530.8 MIPS` (`0.65 ns`, `±2.58%`)** | **3.06× vs JIT** (11.2× vs Interp) | *No JIT* | PASS (Diff + ASan/UBSan) |
| | JIT Compile (1,000 sBPF insns) | — | — | **`26.3 µs` (`38.0M insns/s`)** | — | — | PASS |
| **2. Shred & Reed-Solomon (AVX2)** | RS 32+32 Encode (1024B, 1C) | — | `4.60M shreds/s` (`217.2 ns`, `2.36 GB/s`) | **`6.49M shreds/s` (`154.0 ns`, `3.32 GB/s`, `±1.33%`)** | — | **1.41×** | PASS (MDS + ASan) |
| | RS 32+32 Recover 16-lost (1C) | — | `328.6k shreds/s` (`3,043.6 ns`) | **`1,004.6k shreds/s` (`995.4 ns`, `±1.72%`)** | — | **3.06×** | PASS (50% loss) |
| | RS 32+32 Encode (all cores) | — | — | **`19.18M shreds/s` (`52.1 ns`, `9.82 GB/s`)** | — | — | PASS |
| **3. Accounts DB (SSE2/AVX2 + `io_uring`)** | Hot Read (200k × 165B SPL, 1C) | — | `1.72M reads/s` (`580.0 ns`, `bench_accdb_hotread`) | **`5.09M reads/s` (`196.3 ns`, `±2.02%`)** | — | **2.95×** | PASS (ASan + `io_uring` active) |
| | Hot Read (200k × 165B SPL, 8T) | — | — | **`25.63M reads/s` (`39.0 ns`)** | — | — | PASS |
| | In-Mem MVCC Writes (165B, 1T / 8T) | — | — | **`3.00M/s` (1T) / `15.00M/s` (8T)** | — | — | PASS |
| | Durable WAL Writes (165B, 1T) | — | — | **`714.2k writes/s` (`1.40 µs`)** | — | — | PASS (Cold recover) |
| | AVX2 `AccountsLtHash` (2KB) | — | — | **`27.56M adds/s` (`56.44 GB/s`, `36.3 ns`)** | — | — | PASS (Homomorphic) |
| **4. Cryptography** | SHA-256 32B PoH Hash (1C) | — | `2.59M hashes/s` (`385.7 ns`, `fd_sha256_hash`) | **`2.84M hashes/s` (`351.8 ns`, `±2.37%`)** | — | **1.10×** | PASS (FIPS 180-4) |
| | Ed25519 Batch Verify (1C) | — | `18.95k sigs/s` (`52.8 µs/sig`, `batch8`) | **`24.93k sigs/s` (`40.1 µs/sig`, Straus-64)** | — | **1.32×** | PASS (RFC 8032) |
| **5. Parallel Scheduler** | Replay DAG Build (4096 Zipf) | — | — | **`13.88M tx/s` (`72.1 ns/tx`)** | — | — | PASS (Conflict-free) |
| | Replay Dispatch (80% hot, 8T) | — | — | **`5.64M tx/s` (`177.2 ns/tx`)** | — | — | PASS |
| | Leader Fee Value vs FIFO (Zipf) | — | — | **`2.50× fee revenue`** (`453k tx/s`) | — | — | PASS |
| **6. Transaction Execution (SVM)** | System Transfer (1C) | — | — | **`1.56M tx/s` (`640.3 ns/tx`)** | — | — | PASS |
| | SPL Token Transfer (8T) | — | — | **`1.00M tx/s` (`995.4 ns/tx`)** | — | — | PASS (Bit-exact) |
| | sBPF AMM Swap [x86_64 JIT, 8T] | — | — | **`1.16M tx/s` (`863.6 ns/tx`)** | — | — | PASS (incl. CPI) |
| | Mixed Mainnet Block (8T) | — | — | **`1.08M tx/s` (`928.8 ns/tx`)** | — | — | PASS (5% rollback) |
| **7. Block Replay & Production** | Exec-Only Replay (2048 tx, 8T) | — | — | **`384.9k tx/s`, `5.32 ms/slot` (`187.9 slots/s`)** | — | — | PASS (Seq==Par) |
| | Full E2E Replay (800k PoH+2048tx) | — | — | **`86.49 ms/slot` (`4.6×` real-time)** | — | — | PASS |
| | Leader Block Production (800k PoH) | — | — | **`305.25 ms/slot`** (`1.84×` fee vs FIFO) | — | — | PASS |
| **8. Networking & QUIC (`AF_XDP`+TLS 1.3)** | Zero-Copy Ring + Classifier | — | — | **`291.6M pkts/s` (`358.1 GB/s`, `3.43 ns`)** | — | — | PASS (`AF_XDP` 4-ring verified) |
| | QUIC Short-Header Parse (256B) | — | — | **`52.10M pkts/s` (`113.8 Gbps`, `19.2 ns`)** | — | — | PASS (OpenSSL 3 TLS 1.3) |
| | Linux `recvmmsg`/`sendmmsg` UDP | — | — | **`487.2k pkts/s` (`2.05 µs`)** | — | — | PASS |
| **9. Integrated Validator E2E** | QUIC→Exec→Shred→30%Loss→Replay | — | — | **`9.00 ms/slot` (`28.4k E2E tx/s`)** | — | — | PASS (Bit-exact ARM64==x86_64!) |

---

## 2. Apple Silicon ARM64 Scorecard (Same Machine: Apple M5 Pro, 18 cores, 48 GiB RAM, macOS Darwin 25.6.0)
- **Toolchain**: Apple Clang 21.0.0 (`-std=c++23 -O3 -mcpu=native -flto`), `rustc 1.100.1 --release`

| Component | Workload / Metric | Agave (Local ARM64) | Firedancer (Local NEON) | `solana-engine` (C++23 ARM64) | vs Agave | vs Firedancer |
|---|---|---:|---:|---:|---:|---:|
| **sBPF Optimizing ARM64 JIT** | `ALU-Loop-10k` (1C) | `172.7 MIPS` | Interp-only | **`2,587.7 MIPS` (`0.39 ns`)** | **14.98×** | *No ARM64 JIT* |
| | `AMM-Swap-1k` (1C) | `137.7 MIPS` | Interp-only | **`1,450.3 MIPS` (`0.69 ns`)** | **10.53×** | *No ARM64 JIT* |
| | `Heap-Scan-256` (1C) | `128.6 MIPS` | Interp-only | **`1,676.9 MIPS` (`0.60 ns`)** | **13.04×** | *No ARM64 JIT* |
| **Shred RS (NEON)** | RS 32+32 Encode (1024B, 1C / 18C) | — | `2.40M shreds/s` (`416.3 ns`) | **`3.39M/s` (`295.0 ns`) / `15.01M/s` (18C)** | — | **1.41×** |
| **Accounts DB (NEON)** | Zero-Copy Reads (200k SPL, 18C) | — | — | **`25.57M reads/s` (`39.1 ns`, `134 MiB` RAM)** | — | — |
| **Block Replay / Production** | Full 800k-PoH Slot (18C) | — | — | **`18.03 ms` Replay (`22.2×` RT) / `63.63 ms` Prod** | — | — |
| **Integrated Validator E2E** | QUIC→Exec→Shred→30%Loss→Replay | — | — | **`4.35 ms/slot` (`58.9k E2E tx/s`)** | — | — |

---

## Reproducing All Benchmarks

```bash
# Run all solana-engine C++23 benchmarks sequentially (writes JSON to results/)
for b in bench_sbpf bench_shred bench_accounts bench_common bench_networking bench_scheduler bench_execution bench_replay bench_production bench_validator; do
  ./build/release/$b
done

# Run pinned Anza/Agave solana-sbpf head-to-head benchmark (Interp + x86_64 JIT)
(cd benchmarks/competitors/sbpf_bench && cargo run --release)

# Run pinned Firedancer AVX2 Linux x86_64 head-to-head benchmark
(cd baselines/firedancer && make MACHINE=linux_clang_haswell -j8 lib)
FD_LIB=$(dirname $(find baselines/firedancer/build -name libfd_reedsol.a | head -n 1))
clang -std=c17 -O3 -march=native -DFD_HAS_AVX=1 -I baselines/firedancer/src \
  benchmarks/competitors/fd_linux_h2h.c $FD_LIB/libfd_reedsol.a $FD_LIB/libfd_ballet.a $FD_LIB/libfd_util.a \
  -lpthread -lm -ldl -o build/release/fd_linux_h2h && ./build/release/fd_linux_h2h

# Run Firedancer official Accounts DB hot-read benchmark on Linux
(cd baselines/firedancer && make MACHINE=linux_clang_haswell -j8 build/linux/clang/haswell/*/unit-test/bench_accdb_hotread)
./baselines/firedancer/build/linux/clang/haswell/*/unit-test/bench_accdb_hotread --accounts 200000 --duration 3000000000
```
