# `SPEC.md` — Technical Specification

## 1. Objective

Build an independent, clean-room C++23 Solana runtime and networking stack comprising eight modular, independently testable and benchmarkable engines, plus an integrated validator foundation. Every engine must enforce exact Solana protocol semantics while pushing single-core and multi-core throughput and tail latency beyond Agave and Firedancer.

## 2. Subsystem Contracts & Invariants

### 2.1 Common Primitives, Protocol & Cryptography (`common/`)
- **Primitives**: 32-byte `Pubkey`, 32-byte `Hash`, 64-byte `Signature`, `Slot` (`uint64_t`), `Lamports` (`uint64_t`), `ComputeUnits` (`uint64_t`), canonical Solana `compact-u16` wire codec.
- **Cryptography**:
  - **SHA-256**: Hardware-accelerated single-block and 4-way pipelined SHA-256 (ARMv8.2 `FEAT_SHA256` intrinsics on Apple Silicon / AArch64; SHA-NI / AVX2 fallback on x86_64) for PoH hashing, Merkle shred proofs, and account/bank hashing.
  - **Ed25519**: Pure-C++ RFC 8032 / ZIP-215 / Solana-compatible Ed25519 signing, single verification, and Straus/Pippenger multi-scalar batch verification over Curve25519 (radix-$2^{51}$ field arithmetic with 128-bit carries).
  - **PoH (Proof of History)**: Sequential SHA-256 hash chain `H_{i+1} = SHA256(H_i)` and mixin `H' = SHA256(H_i || mixin)` with SIMD-parallel verification across tick checkpoints.
- **Concurrency & Memory**:
  - `CACHE_LINE_SIZE = 128` bytes (matches Apple Silicon 128B cache lines and spans 2×64B x86_64 cache lines, eliminating false sharing on both architectures).
  - Lock-free bounded SPSC ring buffer (cache-line isolated head/tail with cached shadow indices), MPMC ring buffer, bump/arena allocator, and slab pool.

### 2.2 sBPF Optimizing Compiler & Virtual Machine (`engines/sbpf/`)
- **Instruction Set**: sBPF v0/v1/v2/v3 (64-bit & 32-bit ALU, memory load/store, endian swap, conditional/unconditional jumps, `CALL` internal & syscall, `EXIT`, `LDDW`).
- **Verifier**: Static validation prior to execution (jump targets in bounds, no jumping into `LDDW` second slot, valid opcodes/registers, stack frame depth, no division-by-zero constant checks where applicable).
- **Execution Tiers**:
  1. **Direct-threaded / computed-goto Interpreter** (reference oracle & cold-start baseline).
  2. **Optimizing IR + Native ARM64 JIT Compiler** (`MAP_JIT` + `pthread_jit_write_protect_np` on macOS Apple Silicon; `mmap` RW→RX on Linux AArch64), mapping all 11 sBPF registers (`r0..r10`) directly to dedicated ARM64 GPRs (`x19..x28`, `x9`) with zero register spilling, basic-block compute-unit coalescing, constant folding, dead-code elimination, and inline bounds-checked memory translation.
- **Determinism & Metering**: Exact instruction-by-instruction equivalence between interpreter and JIT, including compute-unit exhaustion, out-of-bounds memory access faults, and syscall invocation.

### 2.3 Fork-Aware Accounts Database (`engines/accounts/`)
- **Semantics**: Multi-versioned, fork-aware key-value store mapping `(Slot/ForkId, Pubkey) -> Account { lamports, owner, executable, rent_epoch, data }`.
- **Architecture**:
  - Sharded **NEON-accelerated SwissTable** index (16-way SIMD control-byte probing in 1 instruction via `vceqq_u8` + bitmask extraction) mapping `Pubkey -> VersionChainHead`.
  - **Copy-on-write MVCC version chain** with fork-ancestor resolution and O(1) root squashing / fork pruning.
  - **Append-only mmap/file-backed storage tier** for durable persistence and recovery, clearly distinguished from pure in-memory cache mode in all benchmarks.
  - **Incremental Accounts Lattice Hash (LtHash / Blake3-style additive state hash)** + Merkle/bank hash computation.

### 2.4 Parallel Transaction Scheduler (`engines/scheduler/`)
- **Two distinct modes**:
  1. **Leader-side priority scheduler**: Maximizes valid block fee revenue under CU budget (48M/60M CU), per-account write-lock CU cap (12M CU), and strict transaction arrival timestamps using conflict-aware priority queues and greedy/lookahead packing.
  2. **Replay dependency scheduler**: Preserves exact block-mandated transaction order for conflicting read/write account pairs while executing non-conflicting transactions across all worker cores via an O(N) per-account dependency DAG and lock-free ready queues.
- **Correctness invariant**: No two concurrently executing transactions may hold `(Write, Read)` or `(Write, Write)` locks on the same `Pubkey`; replay output state must be bit-identical to sequential execution.

### 2.5 Transaction Execution Engine (`engines/execution/`)
- Full transaction lifecycle: wire deserialization, sanitization, Ed25519 signature verification, fee calculation & fee-payer deduction, compute-budget parsing, account loading, native programs (System Program, ComputeBudget, Stake/Vote/Token-compatible fast paths), sBPF program invocation, Cross-Program Invocation (CPI) with privilege & lamport-conservation checks, and atomic commit/rollback on execution failure (fee still charged on failed transactions!).

### 2.6 Block Replay Engine (`engines/replay/`)
- Replays sequences of `Entry` records (PoH ticks + transaction batches), verifies PoH hash chains in parallel across CPU cores, schedules and executes transactions via the parallel replay scheduler, tracks fork ancestry, and computes deterministic `bank_hash = SHA256(parent_bank_hash || accounts_delta_hash || num_sigs || blockhash)`.

### 2.7 Block Production Engine (`engines/production/`)
- Leader pipeline ingesting timestamped transactions, dynamically scheduling high-priority non-conflicting batches within slot deadlines (400ms nominal), mixing transaction batch hashes into a continuous PoH stream, emitting `Entry` records, and slicing them into Merkle-authenticated FEC shreds.

### 2.8 Shred Processing & Erasure Coding Engine (`engines/shred/`)
- Solana Merkle Data & Coding Shred wire format (v2), Merkle proof construction & verification, Ed25519 leader signature verification, and **GF(2^8) Reed-Solomon erasure coding** (encoding + arbitrary erasure recovery for 32+32 and up to 64+64 FEC sets) using cache-line-unrolled NEON `vqtbl1q_u8` / GF(2^8) FFT and Vandermonde/Cauchy pipelines.

### 2.9 Networking Engine (`engines/networking/`)
- Zero-copy lock-free packet ring buffers, SIMD packet classification/parsing, UDP batched I/O (`recvmsg_x`/`sendmsg_x` on Darwin, `recvmmsg`/`sendmmsg` + `AF_XDP` backend on Linux), lightweight QUIC packet framing/stream multiplexer with congestion control, and adversarial malformed-packet resilience.
