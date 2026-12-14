# `CORRECTNESS.md` — Verification & Protocol Compliance Matrix

Correctness is non-negotiable. Every engine has been verified with unconditional `CHECK()` assertions (never compiled out in `-O3 -DNDEBUG` release builds) across unit, property, adversarial/malformed-input, sanitizer (`ASan+UBSan`, `TSan`), and differential tests.

| Module | Unit & Integration | Property / Stress / Adversarial | Differential vs Reference | ASan + UBSan | TSan | Formal / Invariant Check |
|---|---|---|---|---|---|---|
| `common/` (crypto, wire, rings) | PASS (4 suites) | PASS (65k compact-u16, 200k ring stress) | PASS (NIST FIPS 180-4, RFC 8032 TV1-3) | PASS (0 errors) | PASS (0 races) | SPSC + ARM64 `SeqLock` barrier fix |
| `engines/sbpf/` | PASS (5 suites) | PASS (verifier neg tests, traps, recursion) | PASS (Interp == Base JIT == Opt JIT) | PASS (0 errors) | N/A (single-thread VM) | Static CFG / CU bounds |
| `engines/accounts/` | PASS (5 suites) | PASS (40k rehash, 8T concurrent stress) | PASS (MVCC fork tree + WAL cold recover) | PASS (0 errors) | PASS (0 races) | Homomorphic LtHash invariance |
| `engines/scheduler/` | PASS (2 suites) | PASS (5k non-commutative contended txs) | PASS (18C parallel == sequential state) | PASS (0 errors) | PASS (0 races) | Live atomic conflict detector (0 overlaps) |
| `engines/execution/` | PASS (4 suites) | PASS (failed rollback, CPI, lamport check) | PASS (2k parallel == sequential delta hash) | PASS (0 errors) | PASS (0 races) | Lamport conservation & fee rollback |
| `engines/replay/` | PASS (1 suite) | PASS (corrupted PoH reject, sibling forks) | PASS (18C parallel == sequential bank hash) | PASS (0 errors) | — | Deterministic consensus bank hash |
| `engines/production/` | PASS (1 suite) | PASS (hot-account CU cap, fee vs FIFO) | PASS (Leader produce == Follower replay hash) | PASS (0 errors) | — | Causal arrival-time & 12M write CU cap |
| `engines/shred/` | PASS (2 suites) | PASS (50% loss, reversed, dupes, tampered) | PASS (100% data-loss MDS recovery) | PASS (0 errors) | — | GF(2^8) MDS + Merkle proof root |
| `engines/networking/` | PASS (2 suites) | PASS (malformed pkts, DoS rate limit, UDP) | PASS (RFC 9000 varint + stream reassembly) | PASS (0 errors) | — | Bounded connections & packet pool |
| `engines/validator/` | PASS (3-slot E2E + 3+1 Cluster + Mainnet Parity + CLI RPC on ARM64 & Linux x86_64) | PASS (QUIC TLS 1.3 + Base58/Base64 RPC + 25–35% UDP loss + equivocation slashing + ELF64/v0/ALT/Vote/Stake/Secp256k1/P-256 + `.tar.zst` + `io_uring` + `AF_XDP`) | PASS (ARM64 == Linux x86_64 bit-exact `bank_hash` across all 3+1 nodes!) | PASS (0 errors on macOS & Linux) | — | Tower BFT lockouts, >2/3 Ghost fork choice, RFC 9001 GCM auth, Zstd snapshot integrity |
