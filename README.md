# Building a High-Performance Solana Runtime, Validator & Hardware Stack from Scratch in C++23

`solana-engine` is a **25,000-line, independent, from-scratch Solana runtime, networking stack, standalone validator, SystemVerilog RTL suite, and CUDA GPU crypto accelerator** written in modern **C++23** with zero runtime dependency on Agave or Firedancer.

The project set out to answer a simple engineering question: *if you strip away legacy validator abstractions and design every subsystem of a Solana node from first principles—around cache lines, SIMD registers, SSA compiler optimization, lock-free shared memory, Linux kernel bypass, and hardware co-design—can an independent implementation measurably outperform both Anza's **Agave** and Jump Crypto's **Firedancer** on identical hardware without sacrificing a single bit of protocol semantics?*

Across controlled head-to-head benchmarks on **Linux x86_64 (Intel Xeon AVX2/AVX-512)**, **Apple Silicon ARM64 (M5 Pro)**, **Verilator 5.020 RTL simulation**, and an **NVIDIA L4 GPU**, the answer is **yes**:

- **sBPF SSA Optimizing JIT** (`engines/sbpf/`): **`1.94×` to `4.52×` faster than Agave's native x86_64 JIT** (`4,627.8 MIPS` ALU, `1,383.7 MIPS` AMM-Swap, `2,259.8 MIPS` Heap-Scan; `-41%` code size) and **`14.90×` to `18.52×` faster than Agave on ARM64**.
- **Stage-Tiled Reed-Solomon Erasure Coding** (`engines/shred/`): **`1.41×` faster encode** (`6.49M` vs `4.60M shreds/s`) and **`3.06×` faster 16-shred recovery** (`1.005M` vs `328.6k shreds/s`) than Firedancer's AVX2 `libfd_reedsol.a`—producing **`100/100` bit-identical wire parity shreds** to Firedancer.
- **SIMD SwissTable + MVCC + `io_uring` Accounts DB** (`engines/accounts/`): **`2.95×` faster single-core hot reads** than Firedancer's official `bench_accdb_hotread` (`5.09M` vs `1.72M reads/s`; **`25.63M reads/s`** on 8 threads; **`56.44 GB/s`** AVX2 `AccountsLtHash`).
- **Cryptography** (`common/cryptography/`): **`1.10×` faster 32B PoH SHA-256** and **`1.32×` faster Ed25519 batch verification** than Firedancer's `libfd_ballet.a`, verified with **0.00% divergence** across 500 SHA-256 and 100 Ed25519 differential vectors.
- **GPU & RTL Co-Design** (`hardware/`): **`5.19 GH/s` bit-exact PoH SHA-256 verification** (`0.154 ms` per full 800,000-hash Solana slot—**1,826×** a Xeon core) and **`10.25 M shreds/s`** bit-exact RS 32+32 on a real **NVIDIA L4 GPU**, plus **Verilator-verified SystemVerilog RTL** (`16 B/cycle` GF(2^8) FFT butterfly, `64 cycles/block` PoH SHA-256).

> **This repository is structured as a systems-engineering textbook.**
> Every commit in `git log` (`01` through `25`) builds one complete layer in dependency order, with heavy inline teaching commentary explaining *why* every cache-line padding byte, SIMD shuffle, memory barrier, and compiler pass exists.

---

## 1. System Architecture: Tile-Isolated Dataflow from NIC to Consensus

A Solana validator is not a traditional request/response web server—it is a **hard real-time streaming state machine** with a 400 ms slot budget. A single mutex bounce, heap allocation, or kernel socket copy on the hot path destroys tail latency.

Inspired by Firedancer's tile discipline while pushing deeper into C++23 compiler and scheduling architecture, `solana-engine` is organized into **eight independent, standalone-benchmarkable engines**, tied together by cache-line-padded lock-free SPSC rings (`common/concurrency/rings.hpp`) and supervised across OS process boundaries with `mmap(MAP_SHARED)` telemetry and Linux `seccomp-bpf` sandboxing (`engines/validator/tile_supervisor.cpp`):

```mermaid
flowchart LR
    NIC["NIC / UDP / QUIC<br/>AF_XDP 4-Ring UMEM<br/>OpenSSL 3 TLS 1.3"] --> NET["Networking Engine<br/>291.6M pkts/s ring<br/>52.1M QUIC hdr/s"]
    NET --> SIG["SigVerify & Dedup<br/>Straus-64 Ed25519<br/>SHA-256 / CUDA GPU"]
    SIG --> SCHED["Parallel Scheduler<br/>O(N) Conflict DAG<br/>Block-STM + MWIS Bundles"]
    SCHED --> EXEC["SVM Execution Engine<br/>SSA x86_64/ARM64 JIT<br/>7 Mainnet Native Progs"]
    EXEC <--> ACC["Accounts DB<br/>256-Shard SwissTable<br/>MVCC ForkTree + io_uring"]
    EXEC --> REPLAY["Block Replay / Prod<br/>PoH + AccountsLtHash<br/>Bank Hash"]
    REPLAY --> SHRED["Shred & RS Engine<br/>Stage-Tiled Additive FFT<br/>Merkle 32+32 FEC"]
    REPLAY --> CONS["Consensus & Streaming<br/>Tower BFT + Alpenglow<br/>Geyser TCP NDJSON + RPC"]
```

Every subsystem builds into its own static archive (`libsolana_<module>.a`), has its own standalone unit/adversarial/sanitizer test binary (`test_<module>`), and has its own statistical microbenchmark (`bench_<module>`). No engine depends on Agave or Firedancer at runtime.

---

## 2. Deep-Dive Engineering Design Choices

### 2.1 Why C++23 (Instead of Rust or C99)?

Choosing a language for a validator is a trade-off between **control over machine layout** and **abstraction zero-cost**:

- **Agave (Rust)** pays recurring ergonomic taxes in performance-critical loops: `Arc` reference-count atomic traffic across threads, `RwLock` contention on shared account indices, slice bounds checks unless manually bypassed, and borrow-checker friction when building intrusive lock-free structures.
- **Firedancer (C99)** achieves extraordinary mechanical sympathy via explicit memory arenas (`fd_wksp`) and zero dynamic allocation, at the cost of massive preprocessor macro templating (`fd_reedsol_encode_32.c`, `fd_map_dynamic.c`).
- **C++23 (`clang++ -std=c++23 -O3 -march=native -flto`)** gives us **Firedancer's exact hardware control** (128-byte `alignas`, raw SIMD intrinsics, `mmap` executable JIT buffers, Linux `io_uring`/`AF_XDP`/`seccomp-bpf`, zero-allocation arenas) combined with `constexpr` lookup-table generation, `std::span`, zero-overhead templates, and `std::atomic` memory-order discipline—keeping the entire stack readable at ~25k lines.

---

### 2.2 sBPF SSA Optimizing JIT Compiler (`engines/sbpf/`)

Studying the pinned upstream implementations revealed a massive opportunity in Solana's smart-contract VM:
- **Agave (`anza-xyz/sbpf`)** ships a single-pass template JIT that targets **x86_64 only** (falling back to an interpreter on ARM64) and emits mechanical per-instruction bounds checks and ALU sequences without IR-level coalescing.
- **Firedancer (`src/flamenco/vm/`)** uses a carefully tuned C computed-goto interpreter with **no native JIT compiler**.

We built a complete pipeline—static bytecode verifier, ELF64 Solana loader (`R_BPF_64_32/64/RELATIVE`, Murmur3-32 syscalls), computed-goto interpreter, baseline template JIT, and an **SSA-based Optimizing JIT** targeting both **x86_64** (`sbpf_jit_x86_64.cpp`) and **ARM64** (`sbpf_jit_arm64.cpp`):

1. **Zero-Spill 1:1 Register Pinning**: sBPF defines 11 architectural registers (`r0..r10`). On ARM64 (31 GPRs), every single sBPF register lives permanently in a dedicated hardware register (`x19..x28`, `x9`) with **zero stack spills**. On x86_64 (16 GPRs), the hottest registers map directly to callee-saved hardware registers while maintaining full System V ABI compliance across syscalls.
2. **Basic-Block Compute-Unit Coalescing**: Interpreters decrement and check the CU meter on every instruction. Our JIT builds the static CFG, sums each basic block's instruction cost at compile time, and emits a **single `sub cu, bb_cost; jb out_of_cu` check per basic block**.
3. **Trap-Free SSA Bounds-Check Coalescing (`engines/sbpf/sbpf_ssa_opt.hpp`)**: In real Solana contracts (like SPL Token transfers and AMM swaps), a basic block typically loads and stores 6–12 fields from the same base pointer (`[r1+0]`, `[r1+8]`, `[r1+16]`, ...). Translating the sBPF virtual address (`0x100000000` program, `0x200000000` stack, `0x300000000` heap, `0x400000000` input) and bounds-checking *every single load/store* dominates execution time. Our SSA pass identifies contiguous trap-free runs sharing an unmodified base register, merges their `[min_off, max_off + width)` extent into **one single segment check + host pointer cache** (`X16` on ARM64, `[rsp+16]` on x86_64), and lowers all subsequent accesses in the run to single-instruction raw `[host_base + delta]` loads/stores.
4. **Loop-Header 16B Alignment & x86_64 ZF Macro-Fusion**: Natural loop back-edge targets are aligned to 16-byte instruction-fetch boundaries with multi-byte NOPs, and `sub/add/and` feeding a zero-compare branch (`jeq/jne reg, 0`) elides the redundant `test reg, reg` instruction so Intel's front-end fuses the ALU op + conditional jump into a single micro-op.

**Measured impact of `sbpf_ssa_opt.hpp` alone:**
- **Linux x86_64**: `ALU-Loop-10k` jumped `4,307 → 4,627.8 MIPS` (`0.22 ns/insn`, **1.94× Agave x64 JIT**), `AMM-Swap-1k` jumped `965 → 1,383.7 MIPS` (**3.91× Agave x64 JIT**, code size `-41%`: `966 B → 568 B`), and `Heap-Scan-256` jumped `1,531 → 2,259.8 MIPS` (**4.52× Agave x64 JIT**).
- **Apple M5 Pro ARM64**: `AMM-Swap-1k` jumped `1,450 → 2,051.6 MIPS` (**14.90× Agave ARM64**, code size `-38%`) and `Heap-Scan-256` jumped `1,677 → 2,381.7 MIPS` (**18.52× Agave ARM64**).

---

### 2.3 Stage-Tiled Additive FFT Reed-Solomon (`engines/shred/reed_solomon.cpp`)

Solana broadcasts blocks over UDP (Turbine) in FEC sets of **32 data shreds + 32 parity shreds** over $\text{GF}(2^8)$ (primitive polynomial `0x11D`), allowing recovery from up to 50% packet loss.

This subsystem produced one of the best engineering lessons in the project:
- **Iteration 1 (Lost to Firedancer)**: We first built a 4-output-fused Cauchy matrix encoder in NEON ($O(k^2)$). It ran at `982.8 ns/shred` (`1.02M shreds/s`)—**2.32× slower** than Firedancer's real `fd_reedsol` (`416.3 ns/shred`, `2.40M shreds/s`), which uses the $O(k \log k)$ **Lin-Chung-Han Additive FFT** over $\text{GF}(2^8)$.
- **Profiling Firedancer's Bottleneck**: Reading `baselines/firedancer/src/ballet/reedsol/fd_reedsol_encode_32.c`, we noticed Firedancer runs all 5 FFT butterfly stages across a narrow 16B/32B stripe at once. That saturates all architectural SIMD registers and forces reloading the 16-byte split-nibble multiplication lookup tables (`vpshufb` / `vqtbl1q_u8`) on every butterfly.
- **Iteration 2 (Stage-Tiled 64B Loop Inversion)**: A 32-shred FEC set of 1,024-byte shreds is **32 KB**—which fits entirely inside L1 data cache (32–64 KB)! By inverting the loop to execute **one FFT stage across all 1,024 bytes of a shred pair before moving to the next butterfly**, we hoist the `mul_lo` / `mul_hi` nibble tables into SIMD registers **once per 1,024-byte shred** (64× fewer table loads) and unroll **64 bytes (4×16B NEON or 2×32B AVX2) per iteration** to saturate every SIMD execution pipe.

**Result**:
- **Linux x86_64 AVX2**: **`6.49M shreds/s`** (`154.0 ns/shred`) vs Firedancer's `4.60M shreds/s` (**1.41× faster encode**), and **`1.005M shreds/s`** vs `328.6k shreds/s` (**3.06× faster 16-shred erasure recovery**).
- **Wire Compatibility**: Linked directly against Firedancer's `libfd_reedsol.a` in `conformance/diff_firedancer.cpp`, our encoder matched Firedancer's output on **`100/100` random FEC sets (3,276,800 parity bytes, zero single-bit differences)**.

---

### 2.4 256-Shard SIMD SwissTable + MVCC `ForkTree` + `io_uring` Accounts DB (`engines/accounts/`)

Solana accounts state must support millions of concurrent reads, fork-aware MVCC snapshots across competing validator forks, homomorphic `AccountsLtHash` state commitments, and durable storage.

- **Index**: 256 cache-line-aligned shards (`128 B` padded to eliminate false sharing), each backed by an open-addressing **SIMD SwissTable** probing 16 control bytes in a single instruction (`_mm_cmpeq_epi8` + `_mm_movemask_epi8` on x86_64; `vceqq_u8` on ARM64).
- **Zero-Allocation Hot Read Path**: `read_with(pubkey, fork_id, callback)` passes a direct `std::span<const uint8_t>` into the arena without copying account payloads or touching `malloc`.
- **O(1) Lock-Free `ForkTree`**: Every active fork stores a 64-bit atomic ancestor bitmask (`fast_masks_[64]`). Checking whether an account version is visible on `fork_id` is a single lock-free bit-test—zero mutexes.
- **Linux `io_uring` + Sparse `mmap` Cold Tier (`io_uring_storage.cpp`)**: Batched asynchronous disk writes via `liburing` (`io_uring_queue_init` + `io_uring_prep_write` + single `io_uring_submit_and_wait`) paired with an `mmap` cold-account backing store and CRC32-framed WAL cold recovery.
- **AVX2 / NEON `AccountsLtHash`**: Incremental 2,048-byte multiset state hashing via vectorized 16-bit lane additions/subtractions running at **`56.44 GB/s`** (`36.3 ns` per account update).

**Result**: **`5.09M reads/s`** single-core vs Firedancer's official `bench_accdb_hotread` (`1.72M reads/s`) on identical 200k × 165B SPL accounts—a **`2.95×` single-core win**—scaling to **`25.63M reads/s`** on 8 Linux threads and **`25.57M reads/s`** on 18 ARM64 cores in just `134 MiB` RAM.

---

### 2.5 Parallel Execution: O(N) Conflict DAG, Block-STM & Combinatorial MWIS Block Building

Solana transactions explicitly declare their read/write account lock sets upfront—a huge gift for parallelism, *until* 80% of transactions in a block touch the same hot Raydium/Jupiter AMM pool. We address both regimes:

1. **Flat-Arena O(N) Conflict DAG (`engines/scheduler/scheduler.cpp`)**: Maps unique pubkeys per batch into dense integer IDs via a zero-allocation flat hash table, builds a CSR dependency DAG in **`72.1 ns/tx` (`13.88M tx/s`)**, and dispatches conflict-free waves with atomic in-degree decrements (`5.64M tx/s` on 80% Zipf hot contention).
2. **Deterministic Block-STM (`engines/scheduler/speculative_stm.cpp`)**: When transactions contend on shared accounts but have conditional or non-overlapping dynamic paths, static lock graphs serialize them. Our `SpeculativeStmExecutor` executes transactions optimistically in parallel against a multi-version memory (`MvMemory`), validates read-sets in deterministic transaction order, and re-executes only conflicting transactions—verified **bit-exact vs sequential** on 1,000 hot-account transactions under Release and ASan+UBSan.
3. **Combinatorial MWIS Bundle Auction (`engines/production/bundle_auction.cpp`)**: Standard leader schedulers (like FIFO or greedy priority-fee sort) make suboptimal choices when conflicting atomic MEV bundles overlap. Suppose Bundle A pays `125,001` lamports and locks `{Pool_X, Pool_Y}`, while non-conflicting Bundles B (`90,000`) and C (`85,000`) lock `{Pool_X}` and `{Pool_Y}` respectively. Greedy picks A (`125,001`); our `CombinatorialBlockBuilder` simulates every bundle atomically against the SVM (rejecting reverting bundles cleanly), builds the conflict graph, and solves **Maximum-Weight Independent Set (MWIS) + anytime 2-opt local search** to select `{B, C}` = **`175,000` lamports (+40% fee capture)** within the leader deadline.

---

### 2.6 Mainnet Protocol Parity, `seccomp-bpf` Isolation, Geyser & Alpenglow BFT

To ensure this is a real validator architecture rather than isolated microbenchmarks, we built the complete end-to-end validator stack (`engines/validator/`):

- **Kernel-Bypass Networking & RFC 9001 TLS 1.3 QUIC**: Real Linux **`AF_XDP`** 4-ring zero-copy UMEM driver (`af_xdp.cpp` — Fill/Completion/Rx/Tx rings via `setsockopt(SOL_XDP)` + `mmap`), `recvmmsg`/`sendmmsg` batching, zero-copy packet rings (`291.6M pkts/s`), and **OpenSSL 3 TLS 1.3** mutual X.509 Ed25519 QUIC handshakes with AES-128-GCM packet protection (`quic_tls.cpp`).
- **Mainnet Wire & Runtime Surface**: Base58/Base64 JSON-RPC 2.0 (`rpc_server.cpp`), Agave `bincode` CRDS Gossip & Versioned v0 transactions with live **Address Lookup Table (ALT)** resolution (`mainnet_bincode.hpp`), **Zstandard `.tar.zst` Agave `AppendVec` snapshots** (`mainnet_snapshot.cpp`), all **302 exact Agave mainnet SIMD feature gates** (`feature_set.hpp`), and all **7 mainnet native programs & precompiles** (`mainnet_programs.cpp`: Vote + SIMD-0110 TowerSync/SIMD-0033 Timely Vote Credits, Stake, ALT, BPF Upgradeable Loader, Ed25519, Secp256k1 via `libsecp256k1` + Keccak-256, and Secp256r1 Passkey SIMD-0075 via OpenSSL 3).
- **Multi-Process `seccomp-bpf` Tile Supervisor (`tile_supervisor.cpp`)**: Spawns isolated validator tiles via `fork()`, shares lock-free atomic counters over `mmap(MAP_SHARED)`, exports live HTTP Prometheus `/metrics`, and installs a real Linux **`seccomp-bpf`** kernel syscall filter (`PR_SET_SECCOMP` blocking `execve`/`socket`/`clone` with `EPERM`, verified live as `seccomp=1` on Linux).
- **Geyser TCP Streaming & Alpenglow/Votor (SIMD-0326) BFT**: Lock-free `SpscRing<GeyserEvent, 4096>` with inline SPL Token & AMM reserve decoding served over non-blocking TCP NDJSON (`geyser_stream.cpp`), alongside Solana's next-generation **Alpenglow/Votor** consensus (`alpenglow_bft.cpp`: 80% 1-round fast finality, 60%+60% 2-round fallback, 60% skip certificates, and equivocation slashing) in addition to full **Tower BFT + Ghost fork choice**.

---

### 2.7 Hardware/Software Co-Design: Verilator SystemVerilog RTL & NVIDIA L4 CUDA GPU

Because PoH verification (800,000 SHA-256 hashes/slot) and Turbine Reed-Solomon coding are embarrassingly parallel arithmetic kernels, we also implemented and verified real hardware backends under `hardware/`—strictly separated from CPU-only benchmarks:

- **Synthesizable SystemVerilog RTL (`hardware/rtl/`)**:
  - `gf256_fft_rs.sv`: 128-bit single-cycle registered $\text{GF}(2^8)$ Additive FFT butterfly (`16 B/cycle`, polynomial `0x11D`).
  - `sha256_poh_round.sv`: 64-cycle FIPS 180-4 SHA-256 PoH core.
  - Verified cycle-accurately in **Verilator 5.020** (`hardware/simulation/tb_solana_hw.cpp`): `1,000/1,000` 128-bit butterflies and `20/20` 32B PoH blocks matched our C++23 golden models **100% bit-exact**.
- **CUDA C++ GPU Offload (`hardware/cuda/gpu_solana_crypto.cu`)**:
  - Benchmarked on a real **NVIDIA L4 (58 SMs, 23 GB VRAM, CUDA 13.0)** via `cudaEventElapsedTime` with `cudaGetLastError()` and CPU bit-exact verification:
  - **PoH SHA-256 Verify** (65,536 parallel chains × 64 steps): **`5.19 GH/s`** (`8.087 ms` for 41.94M hashes—verifying an entire 800,000-hash slot in **`0.154 ms`**, **1,826×** a Xeon core).
  - **RS 32+32 Encode** (1,024 FEC sets = 65,536 shreds/launch, shared-memory Cauchy matrix): **`10.25 M shreds/s`** (`5.25 GB/s` parity, bit-exact vs CPU).

---

## 3. Real Engineering War Stories (Bugs Caught by Profiling & Sanity Checks)

Good systems engineering is defined by what breaks when you measure honestly:

1. **Negative 18-Core Scaling in Accounts DB (`EXP-004`)**: Our first Accounts DB ran *slower* on 18 cores (`1.20M reads/s`) than on 1 core (`1.49M reads/s`) and consumed `1,057 MiB` of RAM for 200k accounts. Profiling immediately pointed to a global `std::shared_mutex` inside `ForkTree::is_ancestor()` and append-only same-fork overwrites. Replacing the mutex with lock-free 64-bit atomic ancestor bitmasks + cache-line-aligned `SpinRwLock` + in-place same-fork arena reuse boosted 18-core reads **21.32×** (`1.20M → 25.57M reads/s`) and cut memory **7.87×** (`1,057 → 134 MiB`).
2. **ARM64 Weak-Memory `SeqLock` Reordering Bug**: Under ThreadSanitizer and stress testing on Apple Silicon, our initial `SeqLock` allowed a reader load to reorder past the closing sequence check because ARM64 does not provide x86 TSO load-load ordering without an explicit acquire fence. Fixing the barrier protocol eliminated all torn reads under TSan.
3. **Clang 18 UBSan `-fsanitize=function` Guard-Page SEGV on JIT Entry**: When running our x86_64 JIT under Linux Clang 18 UBSan, calling the `mmap`'d JIT function pointer crashed immediately with `SIGSEGV`. Clang 18's `-fsanitize=function` reads an 8-byte RTTI type hash at `fn_ptr - 8`—which landed on the unmapped page directly preceding our `mmap`'d code buffer! Annotating `JitProgram::execute` with `__attribute__((no_sanitize("function")))` resolved it cleanly while keeping full ASan+UBSan active across the entire codebase.
4. **Catching a Silent CUDA Kernel Failure by Checking Hardware Physics**: Our first CUDA RS benchmark printed `20,520 GB/s` in `0.016 ms`. Since an NVIDIA L4's GDDR6 memory bandwidth ceiling is ~300 GB/s, that number was physically impossible. Inspection revealed launching 1,024 threads/block with `dcol[32]` exceeded the SM per-block register limit (`cudaErrorLaunchOutOfResources`), silently skipping the kernel because `cudaGetLastError()` was missing. Switching to 256 threads/block (`FECS * 4` grid), caching the matrix in `__shared__` memory, checking `cudaGetLastError()` after every launch, and asserting CPU bit-exact parity produced the real, verified **`10.25 M shreds/s` (`5.25 GB/s`)** result.

---

## 4. Benchmarking Methodology & Verified Scorecards

Every number below was measured on real hardware with zero fabrication, zero cross-benchmark concurrency (all benchmark binaries run sequentially to avoid CPU contention), identical optimization flags (`-std=c++23 -O3 -march=native -flto` vs `rustc --release` vs Firedancer `MACHINE=linux_clang_haswell`), and pinned upstream revisions:
- **Agave**: `baa14fc92c74d23924b0466dacee75f6d6e69d34`
- **Anza sBPF**: `7f84f986ac68a9d3c42af37283d525543292fbc9`
- **Firedancer**: `1cd3b41c085de1ae2b12ea976472d9b5ee78433a` (and differential conformance vs `1cbc2b7`)

### 4.1 Linux x86_64 Head-to-Head Scorecard (Intel Xeon AVX2/AVX-512, Ubuntu 24.04, Clang 18.1.3)

| Component | Workload / Metric | Agave (x86_64) | Firedancer (AVX2) | `solana-engine` (C++23) | vs Agave | vs Firedancer |
|---|---|---:|---:|---:|---:|---:|
| **sBPF SSA x86_64 JIT** | `ALU-Loop-10k` (1C) | `2,391.4 MIPS` (**JIT**) | Interp-only | **`4,627.8 MIPS`** (`0.22 ns`) | **1.94× vs JIT** | *No JIT* |
| | `AMM-Swap-1k` (1C) | `353.6 MIPS` (**JIT**) | Interp-only | **`1,383.7 MIPS`** (`-41%` code) | **3.91× vs JIT** | *No JIT* |
| | `Heap-Scan-256` (1C) | `499.6 MIPS` (**JIT**) | Interp-only | **`2,259.8 MIPS`** (`0.44 ns`) | **4.52× vs JIT** | *No JIT* |
| **Shred RS (AVX2)** | RS 32+32 Encode (1024B, 1C) | — | `4.60M shreds/s` | **`6.49M shreds/s`** (`19.18M` 8T) | — | **1.41×** |
| | RS 32+32 Recover 16-lost (1C) | — | `328.6k shreds/s` | **`1,004.6k shreds/s`** | — | **3.06×** |
| **Accounts DB (`io_uring`)** | Hot Read (200k × 165B SPL, 1C) | — | `1.72M reads/s` | **`5.09M reads/s`** (`25.63M` 8T) | — | **2.95×** |
| | AVX2 `AccountsLtHash` (2KB) | — | — | **`27.56M adds/s` (`56.44 GB/s`)** | — | — |
| **Cryptography** | SHA-256 32B PoH Hash (1C) | — | `2.59M hashes/s` | **`2.84M hashes/s`** | — | **1.10×** |
| | Ed25519 Batch Verify (1C) | — | `18.95k sigs/s` | **`24.93k sigs/s`** (Straus-64) | — | **1.32×** |
| **Scheduler & SVM** | Replay DAG / Mixed Block (8T) | — | — | **`13.88M DAG/s` / `1.08M tx/s`** | — | — |
| **Replay & Production** | Full 800k-PoH Replay / MWIS Auction | — | — | **`86.49 ms/slot` (`4.6×` RT) / `+40%` MEV** | — | — |
| **Networking (`AF_XDP`)** | Ring Classifier / QUIC Parse | — | — | **`291.6M pkts/s` / `52.1M pkts/s`** | — | — |
| **Integrated Validator** | QUIC→Exec→Shred→30%Loss→Replay | — | — | **`9.00 ms/slot`** (`seccomp=1`) | — | — |

### 4.2 Hardware Acceleration Scorecard (NVIDIA L4 GPU & Verilator 5.020 RTL)

| Accelerator | Kernel / Module | Hardware / Simulator | Measured Throughput | Verification |
|---|---|---|---|---|
| **CUDA GPU PoH** | `gpu_sha256_poh_verify_kernel` (41.94M hashes) | NVIDIA L4 (58 SMs, CUDA 13.0) | **`5.19 GH/s`** (`0.154 ms/slot`, **1,826×** 1C Xeon) | Bit-exact vs CPU |
| **CUDA GPU RS 32+32** | `gpu_gf256_rs_encode_kernel` (655k shreds) | NVIDIA L4 (58 SMs, CUDA 13.0) | **`10.25 M shreds/s`** (`5.25 GB/s` parity) | Bit-exact vs CPU |
| **SystemVerilog RTL** | `gf256_fft_butterfly_16b` (`gf256_fft_rs.sv`) | Verilator 5.020 | **`16 B/cycle`** (1,000/1,000 butterflies) | Bit-exact vs C++23 |
| **SystemVerilog RTL** | `sha256_poh_core` (`sha256_poh_round.sv`) | Verilator 5.020 | **`64 cycles/block`** (20/20 PoH digests) | Bit-exact vs C++23 |

### 4.3 Apple Silicon ARM64 Scorecard (Apple M5 Pro, 18 cores, 48 GiB RAM)

| Component | Workload | Agave (ARM64) | Firedancer (NEON) | `solana-engine` (ARM64) | Speedup |
|---|---|---:|---:|---:|---:|
| **sBPF SSA ARM64 JIT** | `ALU` / `AMM-Swap` / `Heap-Scan` | `172.7` / `137.7` / `128.6 MIPS` | Interp-only | **`2,587.7` / `2,051.6` / `2,381.7 MIPS`** | **14.90×–18.52× vs Agave** |
| **Shred RS (NEON)** | RS 32+32 Encode (1C / 18C) | — | `2.40M shreds/s` | **`3.39M/s` (1C) / `15.01M/s` (18C)** | **1.41× vs Firedancer** |
| **Accounts DB (NEON)** | Zero-Copy Reads (18C) | — | — | **`25.57M reads/s`** (`134 MiB` RAM) | — |
| **Block Replay / E2E** | Full 800k-PoH Slot / E2E Validator | — | — | **`18.03 ms` (`22.2×` RT) / `4.35 ms/slot`** | — |

Full methodology, variance (`±%`), and reproduction commands live in [`BENCHMARKS.md`](BENCHMARKS.md) and [`EXPERIMENTS.md`](EXPERIMENTS.md).

---

## 5. Correctness & Verification Discipline

Performance optimizations are never accepted until correctness is proven with unconditional `CHECK()` assertions (active even in `-O3 -DNDEBUG` builds):

- **Firedancer Differential Conformance (`conformance/diff_firedancer.cpp`)**: **0.00% divergence** across 500 SHA-256 vectors, 100 Ed25519 keygen+sign+verify+tamper vectors, and 100 50%-erasure RS 32+32 FEC sets (`100/100` wire-exact parity).
- **Cross-Architecture Consensus Determinism**: Multi-node cluster replay produces the **exact same `bank_hash`** bit-for-bit on Apple Silicon ARM64 and Intel Xeon Linux x86_64.
- **Sanitizer Cleanliness**: Zero errors under **AddressSanitizer + UndefinedBehaviorSanitizer (`MODE=asan`)** on both macOS ARM64 and Linux x86_64, and zero data races under **ThreadSanitizer (`MODE=tsan`)** on concurrent rings, Accounts DB, scheduler, and execution suites.

See [`CORRECTNESS.md`](CORRECTNESS.md) for the complete verification matrix.

---

## 6. Reading This Repo as a 25-Commit Textbook

If you want to learn how to build a high-performance Solana validator from the ground up, walk `git log --reverse` in order:

| Commits | Chapter / What You'll Learn |
|---|---|
| `01`–`02` | Monorepo build system, cache-line alignment, lock-free SPSC/SeqLock rings, hardware SHA-256/PoH, RFC 8032 Ed25519 Straus batching |
| `03` | sBPF static verifier, computed-goto interpreter, and native ARM64 optimizing JIT compiler |
| `04` | 256-shard SIMD SwissTable, MVCC `ForkTree` bitmasks, `AccountsLtHash`, and durable WAL |
| `05`–`07` | O(N) conflict-graph parallel scheduler, SVM execution + CPI, parallel block replay, and leader block production |
| `08`–`10` | Stage-tiled Additive FFT Reed-Solomon (`1.41×` vs Firedancer), Merkle shreds, zero-copy packet rings, QUIC multiplexer, and 8-engine E2E pipeline |
| `12`–`14` | Full standalone `solana-validator` CLI: Tower BFT, Ghost fork choice, CRDS Gossip, persistent Blockstore, Turbine/Repair, Snapshots, and HTTP JSON-RPC 2.0 |
| `15`–`19` | Native x86_64 optimizing sBPF JIT, AVX2 backends, Linux `io_uring` + `AF_XDP`, OpenSSL 3 TLS 1.3 QUIC, ELF64 loader, 302 Agave SIMD feature gates, all 7 mainnet programs/precompiles, `.tar.zst` snapshots, and Linux H2H benchmarks |
| `20`–`21` | **5×-Scope Pillars 1, 2, 3 & 5**: SSA bounds-check coalescing JIT, Block-STM speculative execution, combinatorial MWIS bundle auction, `seccomp-bpf` multi-process `TileSupervisor`, Firedancer differential conformance, Geyser TCP streaming, and Alpenglow/Votor (SIMD-0326) BFT |
| `22`–`25` | **5×-Scope Pillar 4**: Synthesizable SystemVerilog RTL (`gf256_fft_rs.sv`, `sha256_poh_round.sv`), Verilator 5.020 cosimulation, NVIDIA L4 CUDA GPU crypto/RS kernels, and verified documentation |

---

## 7. Quick Start & Reproduction

Requires `clang++` (C++23) and GNU `make` (optional on Linux: `liburing-dev`, `libzstd-dev`, `libssl-dev`, `libsecp256k1-dev`, `verilator`, and CUDA `nvcc` for GPU offload):

```bash
# 1. Inspect host hardware & auto-detected SIMD / Linux kernel features
make info

# 2. Build and run ALL unit, integration, differential, cluster, mainnet-parity & 5x-pillar tests
make -j$(nproc) test-all

# 3. Run under AddressSanitizer + UndefinedBehaviorSanitizer
make MODE=asan -j$(nproc) test-all

# 4. Run the standalone Solana validator CLI with live Base58/Base64 JSON-RPC 2.0
make -j$(nproc) solana-validator
./build/release/solana-validator --localnet --rpc-port 8899 --slot-ms 200

# 5. Run all C++23 benchmarks sequentially (writes JSON to results/)
for b in bench_sbpf bench_shred bench_accounts bench_common bench_networking bench_scheduler bench_execution bench_replay bench_production bench_validator; do
  ./build/release/$b
done
```

## Documentation Index

- [`BENCHMARKS.md`](BENCHMARKS.md) — Full Linux x86_64, ARM64, NVIDIA L4 CUDA GPU & Verilator RTL scorecards + competitor reproduction commands
- [`CORRECTNESS.md`](CORRECTNESS.md) — Verification matrix (ASan/UBSan, TSan, Firedancer 0.00% diff conformance, Verilator & CUDA checks)
- [`EXPERIMENTS.md`](EXPERIMENTS.md) — Performance engineering experiment log (hypotheses, profiling diagnoses, wins & before/after deltas)
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — Competitor source analysis (Agave, Firedancer, Anza sBPF) and architectural decisions
- [`docs/VALIDATOR_ARCHITECTURE.md`](docs/VALIDATOR_ARCHITECTURE.md) — Complete `solana-validator` subsystem guide
- [`SPEC.md`](SPEC.md), [`ROADMAP.md`](ROADMAP.md), [`REFERENCES.md`](REFERENCES.md), [`STATUS.md`](STATUS.md)
