# `LIMITATIONS.md` — Platform Constraints, Open Gaps & Theoretical Ceilings

## 1. Host Platform Constraints (macOS ARM64)
- **Kernel-bypass networking (`AF_XDP`, DPDK) and `io_uring`**: These are Linux-kernel-only interfaces and cannot execute natively on macOS (`Darwin 25.6.0`). We implement native macOS non-blocking UDP/TCP + `mmap` backends, while keeping Linux `#ifdef __linux__` integration seams clean for bare-metal Linux deployment.
- **Firedancer Full-Tile Execution**: Firedancer's full multi-tile validator binary (`fdctl`) depends on Linux-specific `seccomp`, `AF_XDP`, `hugetlbfs`, and Linux futexes. Firedancer's portable C/NEON Reed-Solomon core (`fd_reedsol_private_encode_32`) was compiled and benchmarked directly head-to-head on this Apple M5 Pro (`1.41×` speedup achieved by our EXP-007 Stage-Tiled 64B NEON Additive FFT); Linux-only Firedancer tiles are explicitly marked `N/A (Linux-only)` rather than estimated.
- **Hardware Acceleration (FPGA / SmartNIC)**: No physical FPGA or SmartNIC is attached to this laptop. No simulated or synthesized hardware numbers are mixed into software benchmark tables.

## 2. Validator Protocol Scope & Mainnet Deployment Boundary
The standalone `solana-validator` binary in `engines/validator/` implements the full local multi-node validator stack:
- CRDS Gossip peer discovery & vote propagation over real UDP
- Deterministic stake-weighted epoch Leader Schedule
- Tower BFT lockout voting, Ghost heaviest-subtree fork choice, >2/3 optimistic confirmation, root finalization, and equivocation slashing
- Persistent Blockstore, Turbine UDP broadcast, and Ed25519-signed UDP Shred Repair
- SHA-256-verified Snapshot export & TCP bootstrap distribution
- HTTP/1.1 Solana JSON-RPC 2.0 server (`sendTransaction`, `getBalance`, `getSlot`, `getClusterNodes`, etc.)

Items intentionally outside local scope before connecting directly to public Solana mainnet-beta:
- **TLS 1.3 handshake inside QUIC** (current `QuicEngine` implements RFC 9000 framing, varints, short-header multiplexing, stream reassembly, and DoS rate limiting; mainnet TPU requires full X.509/Ed25519 TLS 1.3 crypto frames).
- **Full Solana ELF64 loader & all mainnet native/precompile programs** (Vote/Stake/AddressLookupTable/Ed25519/Secp256k1 precompiles, versioned v0 address-table resolution, and mainnet SIMD feature-gate activation schedule).
- **Multi-hundred-gigabyte mainnet ledger/snapshot compatibility** (current binary snapshot & wire block codecs are self-consistent across `solana-engine` clusters rather than Agave `bincode`/`.tar.zst` archive compatible).
