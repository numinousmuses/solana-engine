# `ARCHITECTURE.md` — Systems Architecture & Competitor Analysis

## 1. Host Hardware Profile (Baseline Testbed)

All local measurements in this repository are collected on a single, fully documented machine:

| Property | Value |
|---|---|
| **CPU** | Apple M5 Pro (`arm64-apple-darwin25.6.0`) |
| **Cores** | 18 physical cores (6 P-cores + 12 E/M-cores) |
| **Cache Hierarchy** | 128 B cache line; 128 KB L1i / 64 KB L1d; 16 MB L2 (P-cluster) / 8 MB L2 (E-cluster) |
| **ISA Extensions** | ARMv8/v9 AdvSIMD (NEON), `FEAT_SHA256`, `FEAT_SHA512`, `FEAT_SHA3`, `FEAT_AES`, `FEAT_PMULL`, `FEAT_CRC32`, `FEAT_LSE`, `FEAT_LSE2`, `FEAT_DotProd`, `FEAT_SME2` |
| **Memory** | 48 GiB Unified Memory |
| **Compiler** | Apple Clang 21.0.0 (`-std=c++23 -O3 -mcpu=native -flto`) |
| **Rust Toolchain** | `rustc 1.100.1` (for building Agave & `solana-sbpf` competitor baselines) |

## 2. Competitor Architectural Findings (From Pinned Upstream Source)

We inspected the exact pinned revisions of Agave (`baa14fc9`), `anza-xyz/sbpf` (`7f84f986`), and Firedancer (`1cd3b41c`):

### 2.1 sBPF Virtual Machine
- **Agave (`baselines/sbpf/src/jit.rs`)**: Single-pass template JIT compiler targeting **x86_64 only**. On ARM64 hosts, it falls back to its Rust interpreter. Even on x86_64, it emits per-instruction templates without IR-level constant propagation, dead-code elimination, or cross-instruction register coalescing.
- **Firedancer (`baselines/firedancer/src/flamenco/vm/fd_vm_interp_core.c`)**: Highly tuned C computed-goto interpreter (recent commit `1cd3b41c` optimizes conditional jump branch prediction), with **no native JIT compiler**.
- **Our Opportunity (`engines/sbpf/`)**:
  1. **Direct 1:1 Register Mapping on ARM64**: sBPF has 11 registers (`r0..r10`); ARM64 has 31 general-purpose registers. All 11 sBPF registers live permanently in dedicated ARM64 registers (`x19..x28`, `x9`) with **zero spills**.
  2. **Basic-Block Compute-Unit Coalescing**: Instead of decrementing and checking the CU meter on every single instruction (as interpreters do), we charge `cu -= bb_cost` once per basic block entry / back-edge.
  3. **Optimizing IR Passes**: Constant folding, copy propagation, dead-code elimination, strength reduction (mul/div by power-of-2 → shifts), and branch fusion (`cmp + b.cc` fused directly into ARM64 `cmp`/`subs` + `b.cond` or `cbz`/`cbnz`).
  4. **Fast Memory Region Translation**: Direct base-offset masking for stack/heap/input regions eliminating per-load virtual-address table walks on hot regions.

### 2.2 Accounts Database
- **Agave (`baselines/agave/accounts-db/`)**: Sharded `DashMap`-based in-memory index + immutable `AppendVec` memory-mapped files + background clean/shrink threads. Suffers from Rust `RwLock` contention under skewed hot accounts, pointer chasing in index buckets, and high heap metadata overhead.
- **Firedancer (`baselines/firedancer/src/flamenco/accdb/`)**: Replaced the earlier `funk`/`vinyl` split with a unified fork-aware `fd_accdb` using 128B-aligned shared-memory slab caches and explicit fork IDs.
- **Our Opportunity (`engines/accounts/`)**:
  1. **NEON-Accelerated Sharded SwissTable**: 16-slot control-byte groups probed in parallel with a single `vceqq_u8` NEON vector compare, using 256 power-of-two shards (zero global lock, 128B-aligned shard headers).
  2. **Zero-Allocation Hot Read Path**: Seqlock-protected inline metadata + contiguous arena storage so hot account reads execute without acquiring a mutex or allocating heap memory.
  3. **Intrusive MVCC Fork Tree**: Fork-aware snapshots resolved via bitset ancestor masks in O(1) for active forks (<64 deep) with lock-free read snapshots and append-log persistence.

### 2.3 Reed-Solomon Shred Processing
- **Agave (`baselines/agave/ledger/src/shred/`)**: Uses `reed-solomon-erasure` crate (SIMD split-table GF(2^8) matrix multiplication, O(n·k) encoding/decoding).
- **Firedancer (`baselines/firedancer/src/ballet/reedsol/fd_reedsol_arith_neon.h`)**: Uses **Lin-Chung-Han additive FFT over GF(2^8)** (O(n log n)) with NEON `vqtbl1q_u8` processing **16 bytes per butterfly**, reloading lookup table vectors per operation.
- **Our Opportunity (`engines/shred/`)**:
  1. **Cache-Line-Unrolled 64B/128B NEON GF(2^8) Kernels**: Hoist the 16-byte low/high nibble multiply tables (`vqtbl1q_u8`) into registers once per coefficient and stream **4×16B = 64B** (or **8×16B = 128B = 1 Apple Silicon cache line**) per loop iteration, saturating all 4 NEON execution units and cutting instruction issue count by ~3–4×.
  2. **Batched Hardware SHA-256 Merkle Tree Construction**: Compute 4 sibling SHA-256 nodes in parallel using ARMv8 `vsha256hq_u32` / `vsha256h2q_u32` intrinsics with interleaved register pipelines to hide SHA-256 instruction latency.

### 2.4 Parallel Transaction Scheduler & Execution
- **Agave (`unified-scheduler-logic`, `banking_stage/transaction_scheduler`)**: Uses prio-graph / usage-queue lock tracking with Rust `Arc` cloning and cross-thread channel hops per transaction.
- **Firedancer (`src/disco/pack`, `src/discof/replay`)**: Tile-based fixed-size array conflict bitmaps and microblock scheduling over shared-memory `tango` queues.
- **Our Opportunity (`engines/scheduler/`, `engines/execution/`)**:
  1. **Flat Contiguous Arena Conflict Graph**: Assign dense integer IDs to unique pubkeys per batch via a stack/arena open-addressing hash table (zero heap allocations per block!), track per-account last-writer and active-readers in flat arrays, and emit a compact CSR dependency DAG in O(N).
  2. **Work-Stealing / Lock-Free Ready Ring Execution**: Workers pull ready transactions from 128B-aligned lock-free rings and decrement successor in-degrees atomically (`fetch_sub` with LSE `ldaddal`), maximizing core saturation with sub-microsecond dispatch overhead.

### 2.5 Networking & Pipeline Design
- **Tile-based Shared-Memory Architecture**: Inspired by Firedancer's lock-free `tango` ring discipline, every inter-stage boundary (Net → SigVerify → Dedup → Scheduler → Exec → PoH → Shred) uses cache-line-padded SPSC rings with shadow head/tail pointers so producer and consumer never ping-pong cache lines.
- **OS Transport Layer**: Uses Darwin batched socket syscalls (`recvmsg_x` / `sendmsg_x`) + `kqueue` on macOS, and provides clean `#ifdef __linux__` hooks for `recvmmsg` / `sendmmsg` / `AF_XDP` zero-copy UMEM rings on Linux.
