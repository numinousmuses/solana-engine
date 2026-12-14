# `EXPERIMENTS.md` — Performance Engineering Experiment Log

Every substantive optimization iteration is logged here—including **rejected** experiments—so readers can follow the exact empirical process of hypothesis → implementation → profiling → measurement → keep/reject.

---

## EXP-001: Ed25519 Mixed Coordinates (`GeP2`/`GeCached`/`GePrecomp`) + w-NAF Straus Multi-Scalar Multiplication

- **Subsystem**: `common/cryptography/ed25519.cpp`
- **Hypothesis**: Initial Ed25519 verification used full `GeP3` (4M+4S) doublings, `GeP3+GeP3` (8M) additions, eager carry-propagating `fe_sub`, and separate `[S]B` + `[k]A` scalar multiplications (`125.8 µs/sig`, `7,948 sigs/s`). Switching to Hisil-Wong-Carter-Dawson coordinate switching (`GeP2` 3M+4S doublings, `GeCached` 7M additions, `GePrecomp` 6M affine basepoint additions), lazy uncarried `fe_sub_lazy`, and 5-NAF / 7-NAF Straus dual scalar multiplication should cut field multiplications by ~45% and double verification speed.
- **Measured Result** (Apple M5 Pro, 1 core, clang 21 `-O3 -mcpu=native -flto`, `n=9` trials):
  - **Single Verify**: `125.82 µs` (`7,948 sigs/s`) → **`69.42 µs` (`14,405 sigs/s`)** — **1.81× speedup**
  - **Batch-64 Verify**: `78.24 µs/sig` (`12,782 sigs/s`) → **`56.43 µs/sig` (`17,722 sigs/s`)** — **1.39× speedup** (2.23× over initial single verify)
- **Correctness**: All official RFC 8032 §7.1 vectors (TV1, TV2, TV3) + adversarial bit-flip batch tests pass under Release, ASan+UBSan, and TSan.
- **Decision**: **RETAINED**.

## EXP-002: 4-Way Interleaved ARMv8 `FEAT_SHA256` PoH Verification (`poh_hash_chain_x4`)

- **Subsystem**: `common/cryptography/sha256.cpp`
- **Hypothesis**: Keeping the 256-bit PoH state permanently in NEON big-endian `uint32x4_t` registers avoids 2× `vrev32q_u8` byte-swaps per hash, and interleaving 4 independent PoH streams (`poh_hash_chain_x4`) hides the 2–3 cycle latency of `vsha256hq_u32` on Apple Silicon.
- **Measured Result** (Apple M5 Pro, `n=11` trials):
  - **Sequential PoH (1 core)**: `57.72 ns/hash` (**17.33 M hashes/s**)
  - **4-Way Interleaved PoH (1 core)**: `49.08 ns/hash` (**20.38 M hashes/s** — **+17.6%** single-core throughput)
  - **64-Tick Full Slot Verify (all cores)**: `13.98 ns/hash` (**71.51 M hashes/s** — entire 800,000-hash slot verified in **11.18 ms**)
- **Correctness**: Bit-exact match against NIST FIPS 180-4 vectors and general streaming `Sha256`.
- **Decision**: **RETAINED**.

---

## EXP-003: Native ARM64 Optimizing sBPF JIT vs Baseline JIT, C++ Interpreter, and Pinned Agave (`anza-xyz/sbpf`)

- **Subsystem**: `engines/sbpf/sbpf_jit_arm64.cpp`
- **Hypothesis**: Neither Agave (`anza-xyz/sbpf`, x86_64-only template JIT) nor Firedancer (`src/flamenco/vm`, C computed-goto interpreter) compiles sBPF to native ARM64 machine code. Combining 1:1 spill-free ARM64 register pinning (`r0..r9 -> x19..x28`), basic-block compute-unit coalescing, power-of-2 strength reduction, zero-compare `CBZ`/`CBNZ` fusion, and inline bounds-checked memory translation should achieve >10× speedup over Agave and ~2× over a naive per-instruction template JIT.
- **Measured Result** (Apple M5 Pro, 1 core, identical sBPF bytecode, `n=11` trials):
  - **ALU-Loop-10k (80,005 insns)**: Agave `5.79 ns/insn` (`172.7 MIPS`) → Our Interp `3.94 ns/insn` (`253.6 MIPS`) → Baseline JIT `0.75 ns/insn` (`1,331.6 MIPS`) → **Opt JIT `0.39 ns/insn` (`2,587.7 MIPS`)** (**14.98× vs Agave**, **1.94× vs Baseline JIT**)
  - **AMM-Swap-1k (20,003 insns)**: Agave `7.26 ns/insn` (`137.7 MIPS`) → Our Interp `3.93 ns/insn` (`254.3 MIPS`) → Baseline JIT `0.90 ns/insn` (`1,113.9 MIPS`) → **Opt JIT `0.69 ns/insn` (`1,450.3 MIPS`)** (**10.53× vs Agave**, **1.30× vs Baseline JIT**)
  - **Heap-Scan-256 (41,084 insns)**: Agave `7.78 ns/insn` (`128.6 MIPS`) → Our Interp `4.86 ns/insn` (`205.7 MIPS`) → Baseline JIT `0.80 ns/insn` (`1,246.6 MIPS`) → **Opt JIT `0.60 ns/insn` (`1,676.9 MIPS`)** (**13.04× vs Agave**, **1.35× vs Baseline JIT**)
  - **Compile overhead**: `22.8 µs` for 1,000 sBPF instructions (`43.8M insns/s`).
- **Correctness**: Bit-exact differential parity across Interpreter, Baseline JIT, and Opt JIT (return value, exact CU remaining, guest memory, traps, recursive internal calls, syscalls); 0 errors under ASan+UBSan.
- **Decision**: **RETAINED**.

---

## EXP-004: Accounts DB — Lock-Free ForkTree Bitmasks + Atomic SpinRwLock + In-Place Same-Fork Data Reuse

- **Subsystem**: `engines/accounts/accounts_db.hpp`, `engines/accounts/accounts_db.cpp`
- **Diagnosis from v1 Benchmark**: Initial profiling revealed negative multi-core read scaling (`1.20M reads/s` on 18 cores vs `1.49M reads/s` on 1 core) due to a global `std::shared_mutex` inside `ForkTree::is_ancestor()` and macOS `std::shared_mutex` overhead (~250 ns/op), plus 1,057 MiB RAM bloat from appending overwritten same-fork account data to `data_arena`.
- **Implementation**:
  1. Lock-free `std::atomic<uint64_t> fast_masks_[64]` and `fast_slots_[64]` inside `ForkTree` (zero mutexes on active fork reads!).
  2. Cache-line-aligned atomic `SpinRwLock` replacing `std::shared_mutex` per shard.
  3. In-place `data_arena` reuse whenever an account is overwritten on the same fork with `new_len <= old_len`.
- **Measured Result** (Apple M5 Pro, 200k × 165B SPL accounts, `n=11` trials):
  - **1T `read_with`**: `672.4 ns` (`1.49M/s`) → **`145.5 ns` (`6.87M/s`)** — **4.62× speedup**
  - **18C `read_with`**: `833.7 ns` (`1.20M/s`) → **`39.1 ns` (`25.57M/s`)** — **21.32× speedup**
  - **1T `store` (in-mem)**: `1,009.2 ns` (`0.99M/s`) → **`142.2 ns` (`7.03M/s`)** — **7.10× speedup**
  - **Memory footprint**: `1,057.35 MiB` → **`134.29 MiB`** — **7.87× reduction**
- **Correctness**: Full MVCC fork isolation, root squashing, durable WAL recovery, and 8-thread concurrent stress pass under Release, ASan+UBSan, and TSan.
- **Decision**: **RETAINED**.

---

## EXP-005 & EXP-006: Zero-Allocation Thread-Local Execution Staging + Native Program Read Bypass

- **Subsystem**: `engines/execution/execution_engine.cpp`
- **Diagnosis from v1 Benchmark**: Per-transaction heap allocations (`std::vector<LoadedAccount>` + per-account byte vector copies) contended on macOS libmalloc locks across 18 threads, and every transaction looking up `SYSTEM_PROGRAM` / `SPL_TOKEN_PROGRAM` in `AccountsDb` hit the same shard lock cache line.
- **Implementation**:
  - **EXP-005**: Reuse `thread_local std::vector<LoadedAccount>` populated via zero-copy `db_.read_with()`.
  - **EXP-006**: Short-circuit read-only built-in native program IDs (`SYSTEM_PROGRAM`, `SPL_TOKEN_PROGRAM`, `COMPUTE_BUDGET_PROGRAM`, `VOTE_PROGRAM`) without touching `AccountsDb`.
- **Measured Result** (Apple M5 Pro, `n=9..11` trials):
  - **1-Core System Transfer**: `887.4 ns` (`1.13M tx/s`) → `796.2 ns` (`1.26M tx/s`) → **`388.8 ns` (`2.57M tx/s`)** — **2.28× total speedup!**
  - **18-Core SPL Token Transfer**: `211.2k tx/s` → `297.6k tx/s` → **`412.3k tx/s`** — **1.95× speedup!**
  - **18-Core sBPF AMM Swap (ARM64 JIT)**: `321.7k tx/s` → **`391.2k tx/s`** — **+21.6% speedup!**
  - **18-Core Mixed Mainnet Block**: `298.3k tx/s` → **`373.6k tx/s`** — **+25.3% speedup!**
- **Remaining Bottleneck Identified**: `TxExecutionResult::modified_accounts` and `TxLockSet::from_transaction()` still allocate small vectors per batch; arena-allocating lock sets is the next candidate for multi-core linear scaling above 1M+ TPS on System Transfers.
- **Decision**: **RETAINED**.

---

## EXP-007: Stage-Tiled 64-Byte NEON Additive FFT Reed-Solomon vs Pinned Firedancer `fd_reedsol`

- **Subsystem**: `engines/shred/reed_solomon.cpp`
- **Hypothesis**: Our v1 4-way fused Cauchy Matrix RS encoder (`982.8 ns/shred`, `1.02M shreds/s`, `O(k^2)`) was **2.32× slower** than pinned Firedancer's real NEON `fd_reedsol_private_encode_32` (`416.3 ns/shred`, `2.40M shreds/s`, `O(k log k)` Lin-Chung-Han additive FFT). However, Firedancer's `fd_reedsol_encode_32.c` processes 16 bytes at a time across all 5 FFT stages simultaneously—exhausting all 32 NEON registers and reloading the 16-byte `vqtbl1q_u8` lookup tables on every single butterfly. Inverting the loop to a **Stage-Tiled 64-Byte (4×16B) NEON Additive FFT** keeps the 32 KB shred working set inside L1d (64 KB), hoists `mul_lo`/`mul_hi` ONCE per 1,024-byte shred (64× fewer table loads), and saturates all 4 NEON execution pipes.
- **Measured Result** (Apple M5 Pro, 32+32 FEC set, 1,024-byte shreds, `n=11` trials):
  - **Our v1 4×-Fused Cauchy (1C)**: `982.78 ns/shred` (`1,017,519 shreds/s`, `0.521 GB/s`)
  - **Pinned Firedancer `1cd3b41c` NEON FFT (1C)**: `416.28 ns/shred` (`2,402,222 shreds/s`, `1.230 GB/s`)
  - **Our EXP-007 Stage-Tiled 64B NEON FFT (1C)**: **`295.02 ns/shred` (`3,389,591 shreds/s`, `1.735 GB/s`)** — **1.41× faster than Firedancer** and **3.33× faster than our v1!**
  - **Our EXP-007 Stage-Tiled 64B NEON FFT (18C)**: **`66.63 ns/shred` (`15,007,572 shreds/s`, `7.684 GB/s` payload)**!
- **Correctness**: Exact MDS property verified on 100% data loss (all 32 data shreds erased, recovered from 32 parity shreds), scattered 50% loss, and full Merkle Shredder/Assembler adversarial tests under Release + ASan+UBSan.
- **Decision**: **RETAINED**.
