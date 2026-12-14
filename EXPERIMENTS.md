# `EXPERIMENTS.md` — Performance Engineering Experiment Log

Every substantive optimization iteration is logged here—including **rejected** experiments—so readers can follow the exact empirical process of hypothesis → implementation → profiling → measurement → keep/reject.

---

## EXP-001: Ed25519 Mixed Coordinates (`GeP2`/`GeCached`/`GePrecomp`) + w-NAF Straus Multi-Scalar Multiplication

- **Subsystem**: `common/cryptography/ed25519.cpp`
- **Hypothesis**: Initial Ed25519 verification used full `GeP3` (4M+4S) doublings, `GeP3+GeP3` (8M) additions, eager carry-propagating `fe_sub`, and separate `[S]B` + `[k]A` scalar multiplications (`125.8 µs/sig`, `7,948 sigs/s`). Switching to Hisil-Wong-Carter-Dawson coordinate switching (`GeP2` 3M+4S doublings, `GeCached` 7M additions, `GePrecomp` 6M affine basepoint additions), lazy uncarried `fe_sub_lazy`, and 5-NAF / 7-NAF Straus dual scalar multiplication should cut field multiplications by ~45% and double verification speed.
- **Measured Result** (Apple M5 Pro, 1 core, clang 21 `-O3 -mcpu=native -flto`, `n=9` trials):
  - **Single Verify**: `125.82 µs` (`7,948 sigs/s`) → **`69.42 µs` (`14,405 sigs/s`)** — **1.81× speedup**
  - **Batch-64 Verify**: `78.24 µs/sig` (`12,782 sigs/s`) → **`56.43 µs/sig` (`17,722 sigs/s`)** — **1.39× speedup** (2.23× over initial single verify)
- **Correctness**: All official RFC 8032 §7.1 vectors (TV1, TV2, TV3) + adversarial bit-flip batch tests pass under Release, ASan+UBSan, and TSan.
- **Decision**: **RETAINED**.

## EXP-002: 4-Way Interleaved ARMv8 `FEAT_SHA256` PoH Verification (`poh_hash_chain_x4`)

- **Subsystem**: `common/cryptography/sha256.cpp`
- **Hypothesis**: Keeping the 256-bit PoH state permanently in NEON big-endian `uint32x4_t` registers avoids 2× `vrev32q_u8` byte-swaps per hash, and interleaving 4 independent PoH streams (`poh_hash_chain_x4`) hides the 2–3 cycle latency of `vsha256hq_u32` on Apple Silicon.
- **Measured Result** (Apple M5 Pro, `n=11` trials):
  - **Sequential PoH (1 core)**: `57.72 ns/hash` (**17.33 M hashes/s**)
  - **4-Way Interleaved PoH (1 core)**: `49.08 ns/hash` (**20.38 M hashes/s** — **+17.6%** single-core throughput)
  - **64-Tick Full Slot Verify (all cores)**: `13.98 ns/hash` (**71.51 M hashes/s** — entire 800,000-hash slot verified in **11.18 ms**)
- **Correctness**: Bit-exact match against NIST FIPS 180-4 vectors and general streaming `Sha256`.
- **Decision**: **RETAINED**.
