# `solana-engine` — High-Performance Solana Runtime & Networking Stack in C++23

An independent, from-scratch, production-grade Solana runtime, sBPF optimizing JIT compiler, fork-aware Accounts DB, parallel transaction scheduler, execution/replay/block-production engines, SIMD shred/Reed-Solomon pipeline, and networking stack written in modern **C++23**.

> **How to read this repository (built as a systems engineering textbook):**
> Every commit in `git log` builds one cohesive layer from first principles—starting from hardware-aware primitives and cryptography, then moving step-by-step through the sBPF VM & native JIT compiler, Accounts DB, parallel scheduler, execution/replay/production engines, shred erasure coding, networking, and full validator integration. Every module contains heavy inline commentary explaining the *why* behind memory layouts, cache lines, SIMD instructions, lock-free invariants, and protocol semantics.

## Architecture at a Glance

```
solana-engine/
├── common/                 # Shared zero-overhead foundations
│   ├── primitives/         # Pubkey, Hash, Signature, Slot, compact-u16, Result
│   ├── protocol/           # Solana wire Transaction, Message v0, Shreds, Entries, PoH
│   ├── memory/             # 128B cache-line alignment, huge-page arenas, slab allocators
│   ├── concurrency/        # Lock-free SPSC/MPMC rings, seq-locks, core-pinned worker pools
│   └── cryptography/       # Hardware SHA-256 (ARMv8 SHA2 / x86 SHA-NI), Ed25519, Blake3, Merkle
├── engines/
│   ├── sbpf/               # sBPF verifier, interpreter, IR + native ARM64 optimizing JIT
│   ├── accounts/           # SIMD SwissTable + MVCC fork-aware Accounts DB + append-log storage
│   ├── scheduler/          # Dependency-graph & conflict-bitset parallel transaction scheduler
│   ├── execution/          # Transaction validator, native programs, CPI, SVM execution engine
│   ├── replay/             # Fork-aware parallel block replay + bank hash / LtHash verification
│   ├── production/         # Real-time greedy/knapsack leader block builder + PoH generator
│   ├── shred/              # NEON/AVX2 unrolled GF(2^8) Reed-Solomon FEC + Merkle shred pipeline
│   ├── networking/         # Batched UDP/kqueue (+ Linux AF_XDP) + QUIC + zero-copy tile rings
│   └── validator/          # Integrated end-to-end validator pipeline tying all 8 engines together
├── baselines/              # Pinned git submodules: anza-xyz/agave, firedancer-io/firedancer, anza-xyz/sbpf
├── benchmarks/             # Reproducible harness, statistical reporting, competitor adapters
├── conformance/            # Differential test harnesses against Agave & Firedancer
├── docs/                   # Per-subsystem deep-dive design notes
└── results/                # Machine-readable JSON/CSV benchmark outputs
```

## Quick Start

Requires only `clang++` (C++23) and GNU `make` (zero external C++ dependencies required for core builds):

```bash
# Inspect host hardware & compiler flags
make info

# Build & run the standalone Solana validator CLI with live JSON-RPC
make solana-validator
./build/release/solana-validator --localnet --rpc-port 8899 --slot-ms 200

# Build and run all unit, integration, differential & 3+1 multi-node cluster tests
make test-all

# Run tests with AddressSanitizer + UndefinedBehaviorSanitizer
make MODE=asan test-all

# Run tests with ThreadSanitizer
make MODE=tsan test-all

# Run the standalone benchmark suite
make bench-all
```

## Documentation Index

- [`docs/VALIDATOR_ARCHITECTURE.md`](docs/VALIDATOR_ARCHITECTURE.md) — Complete 14-subsystem `solana-validator` architecture (Gossip, Tower BFT, Turbine, Repair, Snapshot, JSON-RPC)

- [`SPEC.md`](SPEC.md) — Complete subsystem specifications and protocol invariants
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — Systems design, hardware targets, and competitor analysis
- [`ROADMAP.md`](ROADMAP.md) — Dependency-ordered implementation & optimization plan
- [`BENCHMARKS.md`](BENCHMARKS.md) — Continuously updated performance scorecard vs. Agave & Firedancer
- [`CORRECTNESS.md`](CORRECTNESS.md) — Verification matrix, differential testing, and formal checks
- [`EXPERIMENTS.md`](EXPERIMENTS.md) — Optimization log (hypotheses, before/after measurements, wins & rejections)
- [`LIMITATIONS.md`](LIMITATIONS.md) — Honest accounting of platform constraints, open gaps, and theoretical ceilings
- [`REFERENCES.md`](REFERENCES.md) — Pinned upstream commit hashes, verified source paths, and specs
- [`STATUS.md`](STATUS.md) — Live engineering status and next milestones
