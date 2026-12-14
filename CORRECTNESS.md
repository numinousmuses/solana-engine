# `CORRECTNESS.md` — Verification & Protocol Compliance Matrix

Correctness is non-negotiable. Every engine must pass unit, property, adversarial/malformed-input, sanitizer (`ASan+UBSan`, `TSan`), and differential tests before any performance optimization is retained.

| Module | Unit Tests | Property / Fuzz | Differential vs Reference | ASan + UBSan | TSan | Formal / Invariant Proof |
|---|---|---|---|---|---|---|
| `common/` (crypto, wire, rings) | Pending | Pending | RFC 8032 / NIST SHA-256 | Pending | Pending | SPSC linearization proof |
| `engines/sbpf/` | Pending | Pending | Interp vs JIT + `anza-xyz/sbpf` | Pending | Pending | Verifier CFG / CU bounds |
| `engines/accounts/` | Pending | Pending | Sequential reference model | Pending | Pending | MVCC fork-visibility invariant |
| `engines/scheduler/` | Pending | Pending | Sequential exec equivalence | Pending | Pending | Conflict-freedom invariant |
| `engines/execution/` | Pending | Pending | Lamport conservation / fees | Pending | Pending | Atomic rollback invariant |
| `engines/replay/` | Pending | Pending | Sequential bank-hash match | Pending | Pending | Fork-tree determinism |
| `engines/production/` | Pending | Pending | Valid block replay check | Pending | Pending | Arrival-time & CU caps |
| `engines/shred/` | Pending | Pending | Arbitrary erasure recovery | Pending | Pending | GF(2^8) MDS / Merkle proofs |
| `engines/networking/` | Pending | Pending | RFC 9000 / malformed fuzz | Pending | Pending | Zero-leak bounded memory |
| `engines/validator/` | Pending | Pending | End-to-end state-root match | Pending | Pending | — |
