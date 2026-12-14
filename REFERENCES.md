# `REFERENCES.md` — Pinned Upstream Revisions & Verified Source Paths

## 1. Pinned Git Submodules

| Competitor | Repository | Pinned Commit | Commit Date | Notes |
|---|---|---|---|---|
| **Agave** | `https://github.com/anza-xyz/agave` | `baa14fc92c74d23924b0466dacee75f6d6e69d34` | 2026-12-12 | `heads/master` |
| **Firedancer** | `https://github.com/firedancer-io/firedancer` | `1cd3b41c085de1ae2b12ea976472d9b5ee78433a` | 2026-12-11 | `heads/main` (full independent Firedancer, not Frankendancer) |
| **Anza sBPF** | `https://github.com/anza-xyz/sbpf` | `7f84f986ac68a9d3c42af37283d525543292fbc9` | 2026-12-11 | `heads/main` |

## 2. Verified Upstream Component Paths

### Agave (`baselines/agave/`)
- Execution engine: `svm/`, `program-runtime/`, `runtime/` (verified)
- Block replay: `core/src/replay_stage.rs`, `ledger/`, `runtime/` (verified)
- Block production: `core/src/banking_stage.rs`, `poh/`, `turbine/` (verified)
- Accounts DB: `accounts-db/` (verified)
- Parallel scheduler: `core/src/banking_stage/transaction_scheduler/`, `unified-scheduler-logic/`, `unified-scheduler-pool/` (verified)
- Networking: `streamer/`, `quic-client/`, `turbine/` (verified)
- Shreds: `ledger/`, `ledger/src/blockstore.rs`, `turbine/` (verified)
- Benchmarks: `accounts-db/benches/`, `ledger/benches/`, `runtime/benches/`, `poh/benches/`, `poh-bench/`, `core/benches/` (*Note: top-level `bench-tps/` is no longer present at commit `baa14fc9`*)

### Firedancer (`baselines/firedancer/`)
- Execution engine: `src/flamenco/runtime/` (verified)
- Block replay: `src/discof/replay/`, `src/discof/execrp/` (verified)
- Block production: `src/disco/pack/`, `src/discof/execle/`, `src/discof/poh/` (verified)
- Accounts DB: `src/flamenco/accdb/` (*Note: `src/funk/` and `src/vinyl/` were unified/superseded into `src/flamenco/accdb/` at commit `1cd3b41c`*)
- sBPF VM: `src/flamenco/vm/`, `src/ballet/sbpf/` (verified)
- Parallel scheduler: `src/disco/pack/`, `src/discof/replay/` (verified)
- Networking: `src/waltz/`, `src/disco/net/`, `src/disco/quic/` (verified)
- Shreds & Reed-Solomon: `src/disco/shred/`, `src/ballet/shred/`, `src/ballet/reedsol/` (verified)
- Offline replay: `contrib/offline-replay/` (verified)

## 3. Specifications & Literature
- Solana Improvement Documents (SIMDs): `https://github.com/solana-foundation/solana-improvement-documents`
- Lin, Chung, Han (2014), *"Novel Polynomial Basis and Its Application to Reed-Solomon Erasure Codes"*, FOCS 2014 (basis of Firedancer's additive FFT GF(2^8) codec)
- RFC 8032 (Ed25519) & ZIP-215 (canonical/consensus Ed25519 verification rules)
- RFC 9000 (QUIC: A UDP-Based Multiplexed and Secure Transport)
- Abseil SwissTable design (SIMD 16-way control-byte open addressing)
