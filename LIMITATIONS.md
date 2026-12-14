# `LIMITATIONS.md` — Platform Constraints, Open Gaps & Theoretical Ceilings

## 1. Host Platform Constraints (macOS ARM64)
- **Kernel-bypass networking (`AF_XDP`, DPDK) and `io_uring`**: These are Linux-kernel-only interfaces and cannot execute natively on macOS (`Darwin 25.6.0`). We implement:
  - Native macOS high-performance backends (`kqueue` + Darwin batched `recvmsg_x`/`sendmsg_x` + `mmap`/`F_NOCACHE`), AND
  - Clean Linux `#ifdef __linux__` `AF_XDP` / `recvmmsg` / `io_uring` backend interfaces ready for Linux bare-metal deployment.
- **Firedancer Full-Tile Execution**: Firedancer's full multi-tile validator binary (`fdctl`) depends on Linux-specific `seccomp`, `AF_XDP`, `hugetlbfs`, and Linux futexes. However, Firedancer's algorithmic core C modules (`src/ballet/reedsol`, `src/ballet/sha256`, `src/ballet/shred`, `src/flamenco/vm`) are portable C/NEON and can be compiled and benchmarked directly on this Apple M5 Pro where feasible; Linux-only Firedancer tiles are documented explicitly as `N/A (Linux-only)`.
- **Hardware Acceleration (FPGA / SmartNIC)**: No physical FPGA or SmartNIC is attached to this laptop. Any RTL/SystemVerilog designs under `hardware/` are strictly separated from measured software benchmarks and never presented as measured silicon performance.
- **Mainnet Ledger Snapshots**: Without multi-hundred-gigabyte mainnet snapshot downloads on local disk, block replay and accounts-DB benchmarks use deterministic, realistic mainnet-modeled workloads (ZIPF-skewed hot accounts, DeFi AMM swaps, SPL transfers, complex CPIs, and failed transactions) plus conformance test vectors.
