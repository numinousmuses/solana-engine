# `ROADMAP.md` — Dependency-Ordered Implementation & Optimization Plan

Every phase follows: **Research → Baseline → Profile → Design → Implement → Verify → Benchmark → Optimize → Reverify → Commit & Push**.

| Phase | Module | Deliverables | Status |
|---|---|---|---|
| **0** | Repo & Baselines | Monorepo skeleton, pinned Agave/Firedancer/sBPF submodules, build system, docs | In Progress |
| **1** | `common/` + `benchmarks/` | Primitives, wire protocol, 128B-aligned memory & SPSC/MPMC queues, hardware SHA-256, Ed25519 (single + batch), PoH, statistical benchmark harness | Pending |
| **2** | `engines/sbpf/` | sBPF verifier, computed-goto interpreter, optimizing IR + native ARM64 JIT compiler, differential tests & benchmarks vs `anza-xyz/sbpf` and Firedancer `fd_vm` | Pending |
| **3** | `engines/accounts/` | NEON SwissTable sharded index, MVCC fork-aware version chains, append-log persistence, LtHash/bank hash, benchmarks vs Agave/Firedancer patterns | Pending |
| **4** | `engines/scheduler/` | O(N) conflict-DAG replay scheduler + CU/fee-maximizing leader priority scheduler + lock-free multi-core pool, formal conflict-freedom verification | Pending |
| **5** | `engines/execution/` | Transaction sanitizer, fee engine, native programs, sBPF program execution & CPI engine, realistic DeFi/SPL/transfer/failure workloads | Pending |
| **6** | `engines/replay/` | Parallel PoH verifier, fork-aware block replay engine, bank-hash determinism & historical-style block replay benchmarks | Pending |
| **7** | `engines/production/` | Leader real-time block builder, fee/CU optimization under contention & arrival traces, PoH generator + shred emitter | Pending |
| **8** | `engines/shred/` | Merkle data/coding shreds, cache-line-unrolled NEON GF(2^8) Reed-Solomon FEC (encode + recover), benchmarks vs Firedancer `fd_reedsol` & Agave | Pending |
| **9** | `engines/networking/` | Lock-free packet rings, SIMD parser, batched UDP + kqueue (+ Linux AF_XDP hooks), QUIC framing/stream engine, adversarial fuzz/burst tests | Pending |
| **10** | `engines/validator/` | End-to-end integrated validator pipeline (Net → Shred → Replay → Accounts ↔ Leader Production), full scorecard & regression suite | Pending |
