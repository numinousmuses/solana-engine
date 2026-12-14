# `STATUS.md` — Engineering Status Log

- **Current Phase**: Phase 0 (Repository scaffold, pinned competitor baselines, build system, documentation)
- **Host**: Apple M5 Pro (18 cores: 6P + 12E, 48 GiB RAM, macOS Darwin 25.6.0 ARM64)
- **Pinned Baselines**:
  - Agave `baa14fc92c74d23924b0466dacee75f6d6e69d34`
  - Firedancer `1cd3b41c085de1ae2b12ea976472d9b5ee78433a`
  - Anza sBPF `7f84f986ac68a9d3c42af37283d525543292fbc9`
- **Next Actions**:
  1. Implement `common/` (primitives, protocol codecs, 128B memory/concurrency primitives, hardware SHA-256, Ed25519, PoH) + `benchmarks/` statistical harness.
  2. Build competitor microbenchmark harnesses for Agave (`anza-xyz/sbpf`, Agave crates) and Firedancer (`ballet/reedsol`, `flamenco/vm`, etc.) locally on this machine.
  3. Implement, verify, benchmark, and aggressively optimize each of the 8 engines in dependency order, followed by full validator integration.
