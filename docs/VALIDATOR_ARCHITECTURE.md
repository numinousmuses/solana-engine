# `solana-validator` — Complete Independent Solana Validator Architecture

This document walks through how the **8 core high-performance engines** combine with the **6 cluster protocol subsystems** in [`engines/validator/`](../engines/validator/) to form a complete, standalone, multi-node Solana validator binary (`solana-validator`).

## End-to-End Pipeline Diagram

```mermaid
flowchart LR
    RPC["HTTP JSON-RPC 2.0\n(rpc_server.cpp)"] --> Mempool["Tx Sanitizer & Mempool"]
    QUIC["UDP/QUIC TPU Ingress\n(networking_engine.cpp)"] --> Mempool
    Mempool --> Prod["Leader Block Producer\n(production_engine.cpp)"]
    Sched["Epoch Leader Schedule\n(leader_schedule.hpp)"] --> Prod
    Prod --> Exec["SVM + ARM64 sBPF JIT\n(execution_engine.cpp)"]
    Exec <--> AccDB["256-Shard NEON Accounts DB\n(accounts_db.cpp)"]
    Prod --> Shred["Stage-Tiled 64B NEON FFT\nShredder (shred_engine.cpp)"]
    Shred --> BS["Persistent Blockstore\n(blockstore_repair.cpp)"]
    Shred --> Turbine["Turbine UDP Fanout"]
    Turbine -->|"Lossy UDP"| TVU["Follower TVU + Repair\n(blockstore_repair.cpp)"]
    TVU --> Asm["ShredAssembler\n(NEON RS Recovery)"]
    Asm --> Replay["Parallel PoH + DAG Replay\n(replay_engine.cpp)"]
    Replay <--> AccDB
    Replay --> Cons["Tower BFT + Ghost ForkChoice\n(consensus.cpp)"]
    Cons <--> Gossip["UDP CRDS Gossip\n(gossip.cpp)"]
    AccDB --> Snap["TCP Snapshot Server/Client\n(snapshot.cpp)"]
```

## Protocol Subsystems

1. **Stake-Weighted Epoch Leader Schedule (`leader_schedule.hpp`)**:
   - Deterministically maps every slot to its leader in 4-slot consecutive windows using SHA-256 counter-mode sampling weighted by active validator stake.
2. **Tower BFT Consensus & Heaviest-Subtree Fork Choice (`consensus.hpp/.cpp`)**:
   - Maintains an exponential lockout stack (`2^c` slots per confirmation count `c`) preventing slashing / conflicting fork switches.
   - Aggregates Ed25519-signed `VoteRecord`s across peers, flags equivocating double-voters (zeroing their stake weight), tracks **>2/3 Optimistic Confirmation**, and pops finalized **Roots** into `AccountsDb::set_root()`.
3. **CRDS Gossip Over UDP (`gossip.hpp/.cpp`)**:
   - Replicates Ed25519-signed `ContactInfo` (all 6 node endpoints) and `VoteRecord`s via Push/Pull UDP messaging.
4. **Persistent Blockstore, Turbine Broadcast & UDP Repair (`blockstore_repair.hpp/.cpp`)**:
   - Stores shreds per slot (with optional disk WAL persistence), broadcasts Merkle FEC shreds to peers' TVU sockets, and serves Ed25519-authenticated UDP `RepairRequest`s for missing shreds or full orphan slots.
5. **Snapshot Export & TCP Bootstrap (`snapshot.hpp/.cpp`)**:
   - Serializes every live account on the rooted `AccountsDb` fork along with `(slot, bank_hash, poh_hash)` and a trailing SHA-256 integrity checksum. A newly joining validator downloads the snapshot over TCP, verifies the checksum, restores state, and uses UDP Repair to catch up to the live tip.
6. **HTTP/1.1 Solana JSON-RPC 2.0 Server (`rpc_server.hpp/.cpp`) & CLI (`main.cpp`)**:
   - Serves `getHealth`, `getVersion`, `getSlot`, `getBlockHeight`, `getLatestBlockhash`, `getBalance`, `getAccountInfo`, `getEpochInfo`, `getClusterNodes`, `sendTransaction`, and `requestAirdrop`.

## Running `solana-validator`

```bash
# Build the standalone validator executable
make solana-validator

# Run a single-node localnet validator with live JSON-RPC on port 8899
./build/release/solana-validator --localnet --rpc-port 8899 --slot-ms 200

# Query it with curl
curl -s http://127.0.0.1:8899 -X POST -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getSlot"}'
```
