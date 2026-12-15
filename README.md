# solana-engine

`solana-engine` is a Solana runtime, networking stack, standalone validator, CUDA crypto accelerator, and SystemVerilog RTL suite written from scratch in C++23. It is about 25,000 lines of code and has no runtime dependency on Agave or Firedancer.

Every 400 milliseconds, a Solana validator has to finish a tight loop:

- Take in thousands of transactions over QUIC.
- Check their Ed25519 signatures.
- Run smart contracts in parallel against fork-aware account state.
- Prove the passage of time with 800,000 SHA-256 hashes.
- Split the block into erasure-coded UDP packets and vote on which fork wins.

Doing all of that inside 400 ms leaves very little room for lock contention, heap allocations, or extra memory copies.

We built all eight core subsystems of a Solana node from first principles, benchmarked them on identical hardware against Anza's Agave and Jump Crypto's Firedancer, and kept profiling until the numbers beat both.

On Linux x86_64 (Intel Xeon with AVX2/AVX-512) and macOS ARM64 (Apple M5 Pro), the main results look like this:

- The sBPF optimizing JIT runs 1.94x to 4.52x faster than Agave's native x86_64 JIT, and 14.90x to 18.52x faster than Agave on ARM64.
- The AVX2 Reed-Solomon encoder runs 1.41x faster than Firedancer's `libfd_reedsol.a` on encoding and 3.06x faster on 16-shred recovery, while producing bit-identical parity bytes on 100 out of 100 random FEC sets.
- The Accounts DB runs 2.95x faster on single-core hot reads than Firedancer's `bench_accdb_hotread` (5.09M vs 1.72M reads/s), and scales to 25.63M reads/s on 8 threads.
- Single-core 32-byte PoH SHA-256 runs 1.10x faster than Firedancer's `fd_sha256_hash`, and batch Ed25519 verification runs 1.32x faster than `fd_ed25519_verify_batch8`, with zero divergence across 500 SHA-256 and 100 Ed25519 differential tests.
- On an NVIDIA L4 GPU, the CUDA PoH verifier reaches 5.19 GH/s (0.154 ms for a full 800,000-hash slot) and the CUDA Reed-Solomon encoder reaches 10.25M shreds/s, both verified bit-exact against the CPU.

The repository is also organized so you can read `git log --reverse` from commit `01` to commit `25` and watch the stack come together one layer at a time.

## How a validator fits together

Packets arrive from the network card over UDP or QUIC and move through eight stages:

1. Networking (`engines/networking/`) receives packets using Linux `AF_XDP` zero-copy rings or batched UDP sockets, handles OpenSSL 3 TLS 1.3 QUIC handshakes, and pushes raw payloads into lock-free ring buffers.
2. Cryptography (`common/cryptography/`) checks Ed25519 signatures in batches and verifies Proof of History SHA-256 chains.
3. Scheduling (`engines/scheduler/`) looks at which accounts each transaction reads and writes, then groups non-conflicting transactions so multiple CPU cores can run them at the same time.
4. Execution (`engines/execution/`, `engines/sbpf/`) runs native programs and compiled sBPF smart contracts against account state, enforcing compute budgets and rolling back failed transactions.
5. Accounts storage (`engines/accounts/`) holds fork-aware account balances and data in memory, logs writes asynchronously through Linux `io_uring`, and maintains the incremental `AccountsLtHash` state commitment.
6. Block replay and production (`engines/replay/`, `engines/production/`) either verify incoming blocks from other leaders or assemble new blocks when this node is the leader.
7. Shred processing (`engines/shred/`) cuts blocks into 1,228-byte UDP packets called shreds, attaches Merkle proofs, and computes Reed-Solomon parity so peers can recover from heavy packet loss.
8. Consensus and streaming (`engines/validator/`) run gossip, repair, snapshots, JSON-RPC, Tower BFT or Alpenglow/Votor finality, and live Geyser TCP streams.

Each stage builds as its own static library (`libsolana_<module>.a`) with its own test binary and standalone benchmark. Between stages, threads and isolated child processes pass messages through cache-line-padded single-producer, single-consumer rings (`common/concurrency/rings.hpp`) so producer and consumer cores do not bounce cache lines back and forth.

## Why C++23

Agave is written in Rust. Firedancer is written in C99. We wrote `solana-engine` in C++23 (`clang++ -std=c++23 -O3 -march=native -flto`).

In Agave, hot loops frequently pay for `Arc` reference-count updates, `RwLock` contention on shared account tables, and extra allocations when moving structures across threads. Firedancer avoids all of those by managing explicit memory workspaces in C99, though doing generic data structures and unrolled SIMD kernels in C99 takes a lot of preprocessor macros.

C++23 gives us Firedancer's low-level hardware control without C99 macro boilerplate. We get:

- Explicit 128-byte cache-line alignment (`alignas(128)`) and raw AVX2/NEON intrinsics.
- Direct executable `mmap` buffers for JIT code and Linux kernel syscalls (`io_uring`, `AF_XDP`, `seccomp-bpf`).
- Compile-time `constexpr` tables, `std::span`, and templates that keep the whole validator under 25,000 lines.

## Compiling sBPF bytecode faster than Agave's JIT

Solana smart contracts compile down to sBPF, a register-based bytecode with 11 virtual registers (`r0` through `r10`) and four virtual memory regions (program, stack, heap, and account inputs). Every time a contract loads or stores a value, the VM has to translate the virtual address to a host pointer, check that the access stays in bounds, and charge compute units so an infinite loop cannot stall the validator.

Both reference validators leave performance on the table:

- Agave (`anza-xyz/sbpf`) has a single-pass template JIT that only targets x86_64. On ARM64 it drops back to a Rust interpreter, and even on x86_64 it emits bounds checks and instruction sequences one bytecode instruction at a time.
- Firedancer (`src/flamenco/vm/`) runs a tuned C computed-goto interpreter with no native JIT at all.

In `engines/sbpf/`, we built a static verifier, a Solana ELF64 loader, an interpreter, a baseline JIT, and an SSA optimizing JIT for both x86_64 (`sbpf_jit_x86_64.cpp`) and ARM64 (`sbpf_jit_arm64.cpp`).

Four compiler passes produce most of the speedup.

### 1. Register pinning

Keeping sBPF registers in real CPU registers avoids spilling to memory. ARM64 has 31 general-purpose registers, so all 11 sBPF registers sit permanently in `x19` through `x28` and `x9`. On x86_64, the hottest registers stay in callee-saved registers across basic blocks.

### 2. Basic-block compute metering

Interpreters subtract from the compute meter and check for exhaustion on every instruction. Our JIT builds the control-flow graph up front, sums the instruction count of each basic block, and emits one subtraction and branch per block.

### 3. SSA bounds-check coalescing

Take an AMM swap or an SPL Token transfer. Inside one basic block, the contract often reads and writes eight fields off the same base pointer: `[r1 + 0]`, `[r1 + 8]`, `[r1 + 16]`, up to `[r1 + 64]`. Checking the virtual memory region and bounds eight separate times wastes most of the runtime.

Our SSA pass (`engines/sbpf/sbpf_ssa_opt.hpp`) finds contiguous trap-free runs that share an unmodified base register. It merges their `[min_offset, max_offset + width)` span into one segment check, caches the translated host pointer (`X16` on ARM64, `[rsp + 16]` on x86_64), and turns the remaining accesses into plain host loads and stores.

### 4. Loop alignment and zero-flag fusion

Natural loop headers are aligned to 16-byte instruction-fetch boundaries. On x86_64, when `sub`, `add`, or `and` feeds a zero-compare jump, we skip the redundant `test` instruction so the CPU front-end macro-fuses the arithmetic op and the branch into one micro-op.

**Turning on the SSA pass alone cut emitted code size by 38% to 41% and pushed `AMM-Swap-1k` on Linux x86_64 from 965 MIPS to 1,383.7 MIPS (3.91x Agave's x86_64 JIT).** On `Heap-Scan-256`, it reached 2,259.8 MIPS (4.52x Agave's x86_64 JIT), and `ALU-Loop-10k` reached 4,627.8 MIPS (1.94x Agave's x86_64 JIT).

## Beating Firedancer's Reed-Solomon encoder by flipping a loop

Solana sends blocks over UDP so leaders do not wait on TCP retransmissions. Because UDP drops packets, Solana groups shreds into Forward Error Correction (FEC) sets, usually 32 data shreds and 32 parity shreds over the finite field GF(2^8) with polynomial `0x11D`.

Suppose a leader sends 64 shreds and the network drops 32 of them. Because Reed-Solomon is a Maximum Distance Separable code, receiving any 32 of the 64 shreds is enough to reconstruct the missing 32 mathematically.

Our first encoder used a 4-way fused Cauchy matrix in NEON. It did O(k^2) work and ran at 982.8 ns per shred (1.02M shreds/s). When we benchmarked Firedancer's `fd_reedsol` on the same laptop, Firedancer ran at 416.3 ns per shred (2.40M shreds/s). We were 2.32x slower because Firedancer uses an O(k log k) Lin-Chung-Han Additive FFT.

Reading Firedancer's `fd_reedsol_encode_32.c` explained where the next win was hiding. Firedancer runs all five FFT butterfly stages over a narrow 16-byte or 32-byte slice at a time. Keeping the whole butterfly tree alive across a narrow slice fills up every SIMD register and forces the CPU to reload the 16-byte split-nibble multiplication tables (`vpshufb` or `vqtbl1q_u8`) on every butterfly.

A 32-shred FEC set of 1,024-byte shreds is only 32 KB, which already fits inside L1 data cache. Instead of tiling across stages, we inverted the loop in `engines/shred/reed_solomon.cpp` to finish one FFT stage across all 1,024 bytes of a shred pair before moving on. That hoists the multiplication lookup tables into SIMD registers once per 1,024-byte shred (64x fewer table loads) and unrolls 64 bytes per iteration so all SIMD pipes stay full.

On Linux x86_64 AVX2, encoding jumped to 6.49M shreds/s (154.0 ns/shred) compared to Firedancer's 4.60M shreds/s, a 1.41x speedup. Recovering 16 lost shreds ran at 1.005M shreds/s compared to Firedancer's 328.6k shreds/s, a 3.06x speedup. When linked directly against Firedancer's `libfd_reedsol.a` in `conformance/diff_firedancer.cpp`, our encoder produced the exact same parity bytes on 100 out of 100 random FEC sets (3,276,800 bytes checked, zero differences).

## Designing a fork-aware Accounts DB

A Solana validator cannot store accounts in a plain key-value map. While the cluster is voting, a validator tracks several competing forks at once. Account X might hold 100 SOL on fork A, 80 SOL on fork B, and 100 SOL on the finalized root. Every transaction read has to ask: what is the newest version of account X visible along *this* fork's ancestry?

In `engines/accounts/`, we split the index across 256 shards padded to 128-byte cache lines so threads rarely touch the same lock. Each shard is a SIMD SwissTable that checks 16 metadata control bytes in one instruction (`_mm_cmpeq_epi8` + `_mm_movemask_epi8` on x86_64, `vceqq_u8` on ARM64). Hot reads use `read_with(pubkey, fork_id, callback)` to hand the caller a `std::span` straight into the arena without copying bytes or calling `malloc`.

To answer fork-visibility checks without locking, `ForkTree` stores a 64-bit atomic ancestor bitmask (`fast_masks_[64]`) for every active fork. Checking whether a stored version belongs to the current fork is a single lock-free bitmask test.

For durability and cold storage, `io_uring_storage.cpp` batches asynchronous writes through Linux `liburing` alongside a sparse `mmap` cold store and a CRC32-framed write-ahead log for crash recovery. State commitments use vectorized 16-bit lane math (`AccountsLtHash`) at 56.44 GB/s (36.3 ns per 2 KB update).

On 200,000 SPL Token accounts (165 bytes each), single-core hot reads reached 5.09M reads/s on Linux x86_64 versus 1.72M reads/s for Firedancer's `bench_accdb_hotread` (2.95x faster), scaling to 25.63M reads/s on 8 threads.

## Parallel execution, Block-STM, and combinatorial MEV bundles

Solana requires every transaction to declare its read and write accounts up front. When transactions touch disjoint accounts, scheduling them in parallel is straightforward. The hard case is when 80% of transactions in a slot hit the same Raydium or Jupiter pool.

We handle scheduling at three layers:

1. For standard replay (`engines/scheduler/scheduler.cpp`), a zero-allocation flat hash table maps pubkeys in a batch to dense integer IDs and builds a compressed dependency DAG in 72.1 ns per transaction (13.88M tx/s). Worker threads pull ready transactions from lock-free rings and decrement successor in-degrees atomically, sustaining 5.64M dispatches/s even under 80% hot-account Zipf skew.
2. When transactions declare overlapping locks but take dynamic paths that do not always collide, static lock graphs force them to run one by one. `SpeculativeStmExecutor` (`engines/scheduler/speculative_stm.cpp`) implements deterministic Block-STM. Worker threads run transactions optimistically against a multi-version memory (`MvMemory`), validate read sets in strict transaction order, and re-execute only the transactions whose inputs actually changed. We verified it bit-exact against sequential execution across 1,000 hot-account transactions under both Release and ASan+UBSan.
3. For leader block production (`engines/production/bundle_auction.cpp`), greedy priority-fee sorting leaves money on the table when atomic MEV bundles overlap.

Consider three atomic bundles competing for the same slot:

- Bundle A pays 125,001 lamports and locks both Pool X and Pool Y.
- Bundle B pays 90,000 lamports and locks only Pool X.
- Bundle C pays 85,000 lamports and locks only Pool Y.

A greedy scheduler sorted by fee picks Bundle A and collects 125,001 lamports, blocking both B and C. `CombinatorialBlockBuilder` first simulates every bundle atomically against the SVM (discarding any bundle where a transaction reverts), builds the conflict graph between surviving bundles, and runs Maximum-Weight Independent Set (MWIS) plus anytime 2-opt local search within the leader deadline. It picks B and C together for 175,000 lamports, 40% more fee revenue from the exact same set of bundles.

## Networking, sandboxing, consensus, and streaming

Benchmarks of isolated components only prove so much if you cannot wire them into a working node. Under `engines/networking/` and `engines/validator/`, we built the rest of the standalone validator (`solana-validator`).

On Linux, networking and sandboxing work like this:

- `af_xdp.cpp` sets up 4-ring `AF_XDP` zero-copy UMEM descriptors (Fill, Completion, Rx, and Tx rings via `setsockopt(SOL_XDP)` and `mmap`), alongside `recvmmsg`/`sendmmsg` batching. Zero-copy ring classification runs at 291.6M packets/s.
- `quic_tls.cpp` runs OpenSSL 3 TLS 1.3 mutual X.509 Ed25519 QUIC sessions, with short-header parsing at 52.10M packets/s.
- `tile_supervisor.cpp` isolates tiles across OS processes with `fork()`, exports lock-free telemetry over `mmap(MAP_SHARED)` and Prometheus `/metrics`, and installs a Linux `seccomp-bpf` filter (`PR_SET_SECCOMP`) that blocks `execve`, `socket`, and `clone` with `EPERM`.

For mainnet protocol compatibility, the validator implements:

- Base58 and Base64 JSON-RPC 2.0 (`rpc_server.cpp`).
- Agave `bincode` CRDS gossip and Versioned v0 transactions with Address Lookup Table resolution (`mainnet_bincode.hpp`).
- Zstandard `.tar.zst` Agave `AppendVec` snapshot loading and saving (`mainnet_snapshot.cpp`).
- All 302 exact Agave mainnet SIMD feature gates (`feature_set.hpp`).
- Native programs in `mainnet_programs.cpp`: Vote (with SIMD-0110 TowerSync and SIMD-0033 Timely Vote Credits), Stake, Address Lookup Table, and BPF Upgradeable Loader.
- Signature precompiles in `mainnet_programs.cpp`: Ed25519, Secp256k1 (via `libsecp256k1` and Keccak-256), and Secp256r1 Passkey (via OpenSSL 3).

On top of Tower BFT and Ghost fork choice, we also implemented two newer validator subsystems:

- `geyser_stream.cpp` pushes account and slot updates through a lock-free `SpscRing<GeyserEvent, 4096>`, decodes SPL Token and AMM reserves inline, and serves live NDJSON over non-blocking TCP.
- `alpenglow_bft.cpp` implements Solana's Alpenglow / Votor (SIMD-0326) finality rules, including 80% stake single-round fast finality, 60% plus 60% two-round fallback finality, 60% skip certificates, and equivocation slashing.

## Offloading crypto to CUDA GPUs and SystemVerilog RTL

Generating a Proof of History chain is sequential, because hash N depends on hash N-1. Verifying a PoH chain is the opposite. A Solana slot contains 64 tick checkpoints across 800,000 hashes, so a verifier can check all 64 segments in parallel, or verify thousands of segments at once when catching up.

Because PoH verification and GF(2^8) Reed-Solomon coding are pure parallel arithmetic, we built two hardware backends under `hardware/` and benchmarked them separately from the CPU stack.

On a real NVIDIA L4 GPU (58 SMs, 23 GB VRAM, CUDA 13.0), `hardware/cuda/gpu_solana_crypto.cu` runs two kernels verified bit-exact against CPU reference code:

- `gpu_sha256_poh_verify_kernel` runs 65,536 parallel 32-byte PoH chains for 64 steps each (4.19M hashes per launch) and sustains 5.19 GH/s (8.087 ms for 41.94M hashes across 10 launches). That is 1,826x faster than a single Xeon core, or 0.154 ms for a full 800,000-hash slot.
- `gpu_gf256_rs_encode_kernel` encodes 1,024 FEC sets per launch (65,536 shreds) with the Cauchy matrix cached in shared memory and sustains 10.25M shreds/s (5.25 GB/s of parity).

We also wrote two synthesizable SystemVerilog RTL cores under `hardware/rtl/` and verified them cycle-accurately in Verilator 5.020 (`hardware/simulation/tb_solana_hw.cpp`):

- `gf256_fft_rs.sv` implements a 128-bit single-cycle registered GF(2^8) Additive FFT butterfly (16 bytes per cycle) and matched our C++23 model bit-exact across 1,000 forward and inverse butterflies.
- `sha256_poh_round.sv` implements a 64-cycle FIPS 180-4 SHA-256 PoH core and matched our C++23 model bit-exact across 20 PoH blocks.

**The RTL is verified in cycle-accurate Verilator simulation, not synthesized or placed-and-routed onto a physical FPGA board.** We do not claim FPGA clock frequencies or board-level throughput from simulation.

## Four bugs caught by profiling and sanity checks

### 1. Negative multi-core scaling in the Accounts DB

In `EXP-004`, our first Accounts DB got slower as we added cores. Throughput dropped from 1.49M reads/s on 1 core to 1.20M reads/s on 18 cores, and 200,000 accounts ate 1,057 MiB of RAM.

Profiling pointed to a global `std::shared_mutex` inside `ForkTree::is_ancestor()` and append-only writes that never reused arena space on same-fork overwrites. Switching to 64-bit atomic ancestor bitmasks, a cache-line-aligned `SpinRwLock`, and in-place arena reuse brought 18-core reads up 21.3x (to 25.57M reads/s) and cut RAM 7.87x (to 134 MiB).

### 2. ARM64 memory reordering in SeqLock

Under ThreadSanitizer on Apple Silicon, our initial `SeqLock` let a reader load reorder past the closing sequence check. x86_64 gives you TSO load-load ordering automatically, while ARM64 does not. Adding explicit acquire barriers eliminated the torn reads.

### 3. Clang 18 UBSan crashing on JIT entry

Running the x86_64 JIT under Linux Clang 18 UBSan crashed immediately with `SIGSEGV`. Clang 18's `-fsanitize=function` checks an 8-byte RTTI signature at `fn_ptr - 8`, which landed directly on the unmapped guard page before our `mmap` code buffer.

Annotating `JitProgram::execute` with `__attribute__((no_sanitize("function")))` fixed the crash while keeping ASan and UBSan enabled everywhere else.

### 4. Catching a silent CUDA kernel failure

Our first NVIDIA L4 CUDA Reed-Solomon run printed 20,520 GB/s in 0.016 ms. An L4 only has about 300 GB/s of GDDR6 memory bandwidth, so that result was physically impossible.

Launching 1,024 threads per block with a 32-byte per-thread array had exceeded the SM register limit (`cudaErrorLaunchOutOfResources`). Because we had not checked `cudaGetLastError()`, the kernel never launched. Dropping the block size to 256 threads, caching the Cauchy matrix in `__shared__` memory, checking `cudaGetLastError()` after every launch, and verifying the GPU output byte-for-byte against a CPU reference produced the real 10.25M shreds/s (5.25 GB/s) measurement.

## Comparing the benchmarks

All numbers below were measured on real hardware with release builds (`clang++ -std=c++23 -O3 -march=native -flto`, `rustc --release`, and Firedancer `MACHINE=linux_clang_haswell`). Every benchmark binary ran sequentially so background jobs could not steal CPU cache or cores.

Competitor code is pinned to exact commits:

- Agave `baa14fc92c74d23924b0466dacee75f6d6e69d34`
- Anza sBPF `7f84f986ac68a9d3c42af37283d525543292fbc9`
- Firedancer `1cd3b41c085de1ae2b12ea976472d9b5ee78433a` (differential conformance also checked against `1cbc2b7`)

### Linux x86_64 (Intel Xeon AVX2/AVX-512, Ubuntu 24.04, Clang 18.1.3)

| Subsystem | Workload | Agave (x86_64) | Firedancer (AVX2) | solana-engine (C++23) | Speedup |
| --- | --- | --- | --- | --- | --- |
| sBPF SSA JIT | ALU-Loop-10k (1C) | 2,391.4 MIPS (JIT) | Interp-only | 4,627.8 MIPS (0.22 ns) | 1.94x vs Agave JIT |
| sBPF SSA JIT | AMM-Swap-1k (1C) | 353.6 MIPS (JIT) | Interp-only | 1,383.7 MIPS (-41% code) | 3.91x vs Agave JIT |
| sBPF SSA JIT | Heap-Scan-256 (1C) | 499.6 MIPS (JIT) | Interp-only | 2,259.8 MIPS (0.44 ns) | 4.52x vs Agave JIT |
| Shred RS | 32+32 encode, 1024B (1C) | — | 4.60M shreds/s | 6.49M shreds/s (19.18M 8T) | 1.41x vs Firedancer |
| Shred RS | 32+32 recover 16 lost (1C) | — | 328.6k shreds/s | 1,004.6k shreds/s | 3.06x vs Firedancer |
| Accounts DB | Hot read, 200k SPL (1C) | — | 1.72M reads/s | 5.09M reads/s (25.63M 8T) | 2.95x vs Firedancer |
| Accounts DB | AVX2 AccountsLtHash (2KB) | — | — | 27.56M adds/s (56.44 GB/s) | — |
| Cryptography | 32B PoH SHA-256 (1C) | — | 2.59M hashes/s | 2.84M hashes/s | 1.10x vs Firedancer |
| Cryptography | Ed25519 batch verify (1C) | — | 18.95k sigs/s | 24.93k sigs/s (Straus-64) | 1.32x vs Firedancer |
| Scheduler / SVM | Replay DAG / mixed block (8T) | — | — | 13.88M DAG/s / 1.08M tx/s | — |
| Replay / Prod | 800k-PoH replay / MWIS auction | — | — | 86.49 ms/slot / +40% MEV | — |
| Networking | Ring classifier / QUIC parse | — | — | 291.6M pkts/s / 52.1M pkts/s | — |
| Validator E2E | QUIC to Replay (30% UDP loss) | — | — | 9.00 ms/slot (seccomp=1) | — |

### Hardware offload (NVIDIA L4 GPU and Verilator 5.020 RTL)

| Target | Kernel or module | Hardware or simulator | Measured result | Verification |
| --- | --- | --- | --- | --- |
| CUDA PoH | `gpu_sha256_poh_verify_kernel` | NVIDIA L4 (58 SMs, CUDA 13.0) | 5.19 GH/s (0.154 ms/slot) | Bit-exact vs CPU |
| CUDA RS | `gpu_gf256_rs_encode_kernel` | NVIDIA L4 (58 SMs, CUDA 13.0) | 10.25M shreds/s (5.25 GB/s) | Bit-exact vs CPU |
| SystemVerilog | `gf256_fft_butterfly_16b` | Verilator 5.020 | 16 B/cycle (1,000 butterflies) | Bit-exact vs C++23 |
| SystemVerilog | `sha256_poh_core` | Verilator 5.020 | 64 cycles/block (20 digests) | Bit-exact vs C++23 |

### macOS ARM64 (Apple M5 Pro, 18 cores, 48 GiB RAM, Apple Clang 21)

| Subsystem | Workload | Agave (ARM64) | Firedancer (NEON) | solana-engine (ARM64) | Speedup |
| --- | --- | --- | --- | --- | --- |
| sBPF SSA JIT | ALU / AMM / Heap-Scan (1C) | 172.7 / 137.7 / 128.6 MIPS | Interp-only | 2,587.7 / 2,051.6 / 2,381.7 MIPS | 14.90x to 18.52x vs Agave |
| Shred RS | 32+32 encode (1C / 18C) | — | 2.40M shreds/s | 3.39M/s (1C) / 15.01M/s (18C) | 1.41x vs Firedancer |
| Accounts DB | Zero-copy hot reads (18C) | — | — | 25.57M reads/s (134 MiB RAM) | — |
| Replay / E2E | 800k-PoH slot / E2E validator | — | — | 18.03 ms / 4.35 ms/slot | — |

One caveat is that the head-to-head rows compare the specific subsystems we could build and run directly against Agave and Firedancer libraries on identical hardware. The full-pipeline rows (like 9.00 ms end-to-end slot replay) are standalone measurements on our own validator stack, not apples-to-apples comparisons against a live mainnet Firedancer deployment under 500M-account production traffic.

## Verification

Every test binary uses unconditional `CHECK()` assertions that stay active even in `-O3 -DNDEBUG` release builds.

- Differential conformance against Firedancer (`conformance/diff_firedancer.cpp` + `conformance/fd_c_shim.c`) passed with 0.00% divergence across 500 SHA-256 vectors, 100 Ed25519 keygen/sign/verify/tamper vectors, and 100 50%-erasure Reed-Solomon 32+32 FEC sets (including 100/100 exact wire parity matches).
- Running the 3+1 multi-node cluster test produces the exact same `bank_hash` bit-for-bit on Apple Silicon ARM64 and Intel Xeon Linux x86_64.
- All test suites pass with zero errors under AddressSanitizer and UndefinedBehaviorSanitizer (`MODE=asan`) on both macOS and Linux, and concurrent suites pass with zero data races under ThreadSanitizer (`MODE=tsan`).

## Reading the commit history

If you want to follow how the codebase was built from empty directory to full validator, read `git log --reverse` in order:

| Commits | What gets built |
| --- | --- |
| 01 to 02 | Build system, cache-line arenas, lock-free SPSC and SeqLock rings, hardware SHA-256/PoH, RFC 8032 Ed25519 |
| 03 | sBPF verifier, computed-goto interpreter, and native ARM64 optimizing JIT |
| 04 | 256-shard SIMD SwissTable, MVCC `ForkTree` bitmasks, `AccountsLtHash`, and durable WAL |
| 05 to 07 | O(N) conflict-DAG scheduler, SVM execution and CPI, parallel block replay, and leader block production |
| 08 to 10 | Stage-tiled Additive FFT Reed-Solomon, Merkle shreds, zero-copy packet rings, QUIC multiplexer, and 8-engine E2E pipeline |
| 12 to 14 | Standalone `solana-validator` CLI, Tower BFT, Ghost fork choice, CRDS gossip, blockstore, repair, snapshots, and JSON-RPC |
| 15 to 19 | Native x86_64 sBPF JIT, AVX2 backends, Linux `io_uring` and `AF_XDP`, OpenSSL 3 TLS 1.3 QUIC, ELF64 loader, 302 SIMD features, 7 mainnet native programs, `.tar.zst` snapshots, and Linux head-to-head benchmarks |
| 20 to 21 | SSA bounds-check coalescing JIT, Block-STM speculative execution, MWIS bundle auction, `seccomp-bpf` multi-process tiles, Firedancer differential conformance, Geyser TCP streaming, and Alpenglow/Votor BFT |
| 22 to 25 | Synthesizable SystemVerilog RTL, Verilator 5.020 cosimulation, NVIDIA L4 CUDA kernels, and updated scorecards |

## Running it yourself

Core builds need only `clang++` (C++23) and GNU `make`. On Linux, optional system libraries enable `liburing`, `libzstd`, OpenSSL 3, `libsecp256k1`, Verilator, and CUDA `nvcc`.

```bash
# Inspect detected CPU features and optional Linux libraries
make info

# Build and run all unit, integration, differential, cluster, mainnet-parity, and 5x-pillar tests
make -j$(nproc) test-all

# Run the full test suite under AddressSanitizer and UndefinedBehaviorSanitizer
make MODE=asan -j$(nproc) test-all

# Build and launch the standalone validator CLI with JSON-RPC on port 8899
make -j$(nproc) solana-validator
./build/release/solana-validator --localnet --rpc-port 8899 --slot-ms 200

# Run all C++23 benchmarks sequentially (writes JSON to results/)
for b in bench_sbpf bench_shred bench_accounts bench_common bench_networking bench_scheduler bench_execution bench_replay bench_production bench_validator; do
  ./build/release/$b
done
```

## More documentation

- [`BENCHMARKS.md`](BENCHMARKS.md) has the full scorecards, variance numbers, and competitor reproduction commands.
- [`CORRECTNESS.md`](CORRECTNESS.md) lists unit, sanitizer, differential, Verilator, and CUDA verification results.
- [`EXPERIMENTS.md`](EXPERIMENTS.md) logs individual optimization iterations and before/after measurements.
- [`ARCHITECTURE.md`](ARCHITECTURE.md) covers competitor source analysis and hardware layouts.
- [`docs/VALIDATOR_ARCHITECTURE.md`](docs/VALIDATOR_ARCHITECTURE.md) documents the standalone `solana-validator` subsystems.
- [`SPEC.md`](SPEC.md), [`ROADMAP.md`](ROADMAP.md), [`REFERENCES.md`](REFERENCES.md), and [`STATUS.md`](STATUS.md) track requirements, references, and project status.
