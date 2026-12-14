# `ROADMAP.md` — Dependency-Ordered Implementation & Optimization Plan

Every phase followed: **Research → Baseline → Profile → Design → Implement → Verify → Benchmark → Optimize → Reverify → Commit & Push**.

| Phase | Module | Deliverables | Status |
|---|---|---|---|
| **0** | Repo & Baselines | Monorepo skeleton, pinned Agave (`baa14fc9`), Firedancer (`1cd3b41c`), Anza sBPF (`7f84f986`) submodules, build system, docs | **Done** |
| **1** | `common/` + `benchmarks/` | Primitives, wire protocol, 128B-aligned memory & SPSC/MPMC/SeqLock rings, ARMv8 hw SHA-256 + 4x PoH, RFC 8032 Ed25519 + Straus batch verify, statistical bench harness | **Done** |
| **2** | `engines/sbpf/` | sBPF verifier, computed-goto interpreter, native ARM64 optimizing JIT (`10.5x–15.0x` vs local Agave `solana-sbpf`) | **Done** |
| **3** | `engines/accounts/` | 256-shard NEON SwissTable, MVCC fork-aware version chains + lock-free ForkTree (`25.57M reads/s`), NEON `AccountsLtHash`, durable WAL | **Done** |
| **4** | `engines/scheduler/` | O(N) conflict-DAG replay scheduler (`12.94M tx/s` DAG build, `4.68M tx/s` 80%-hot dispatch) + fee-density leader wave packer (`2.50x` fee value vs FIFO) | **Done** |
| **5** | `engines/execution/` | Transaction sanitizer, fee/rollback engine, System/SPL/ComputeBudget fast paths, ARM64-JIT sBPF + `SOL_CPI` (`2.57M tx/s` 1C transfer, `391k tx/s` 18C AMM) | **Done** |
| **6** | `engines/replay/` | Parallel PoH verifier + fork-aware parallel block replay (`18.03 ms` full 800k-PoH slot = `22.2x` real-time, bit-exact bank hash) | **Done** |
| **7** | `engines/production/` | Leader real-time block builder (`63.63 ms` full 800k-PoH slot, `1.84x` fee revenue vs FIFO, bit-exact follower replay) | **Done** |
| **8** | `engines/shred/` | Merkle data/coding shreds + Stage-Tiled 64B NEON Additive FFT Reed-Solomon (`3.39M shreds/s` 1C = `1.41x` vs local Firedancer `fd_reedsol`; `15.01M shreds/s` 18C) | **Done** |
| **9** | `engines/networking/` | Zero-copy packet rings (`431.5M pkts/s`), SIMD classifier, RFC 9000 QUIC Short-Header multiplexer (`56.26M pkts/s` = `122.9 Gbps`), real OS loopback UDP batching | **Done** |
| **10** | `engines/validator/` (Core Pipeline) | Full 8-engine integrated Leader ↔ Follower Validator pipeline (QUIC → Produce → 35% UDP Loss → RS Recover → Parallel Replay → Bit-Exact Consensus Bank Hash & Root Finalization) | **Done** |
| **11** | `engines/validator/` (Complete Multi-Node Validator & CLI) | Stake-weighted `LeaderSchedule`, `TowerBft` + Ghost `ForkChoice` (equivocation slashing + early-vote buffering), UDP CRDS `GossipService`, persistent `Blockstore` + Turbine + signed UDP Repair, TCP `SnapshotServer`, HTTP/1.1 JSON-RPC 2.0 (`JsonRpcServer`), standalone `solana-validator` CLI binary, and live 3+1 multi-node cluster E2E verification | **Done** |
