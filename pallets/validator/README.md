# Pallet Validator

Validator escrow staking, bond-weighted GRANDPA authority management, on-chain finality and vote verification, and state-tree liveness challenges.

## Overview

Validators bond transferable balance into a dedicated escrow account (`BondEscrow`), which deactivates the bonded issuance until refund or slash. Bond size maps to integer voting and reward weight through `WeightUnit`. Genesis zero-bond seats retain a transitional minimum voting weight until they bond or exit.

Two execution loops drive the pallet.

1. **Per-block proof intake.** Nodes submit unsigned validator reports and at most one `valqual0` inherent per block. The runtime verifies 2/3+ weighted GRANDPA commits with GHOST ancestries to advance `AnchoredFinality`. It also records precommit votes, stall prevotes, and 128-step state-tree challenge digests, slashing fraudulent digests in full. Single-pass block caches avoid duplicate verification between `pre_dispatch` and dispatch.
2. **Session-boundary settlement.** `pallet_session::SessionManager` and GRANDPA rotation hooks run at each session boundary. Session end checks qualification (a GRANDPA vote plus both state challenges) and pays `RewardPot` by start-of-session `paid_weight`, routing remainders to `TreasuryAccount`. It then runs correlation-aware offline kicks under three circuit breakers, drains finality-gated unbonding payouts up to the per-session cap, and prunes expired evidence. Session start schedules unbonding for departed validators, freezes the next `SessionSnapshot`, and rotates bond-weighted GRANDPA authorities.

## Architecture

```mermaid
flowchart TB
    subgraph External["External Drivers"]
        Tx["Signed and Root Calls"]
        Node["Node Services (unsigned tx, valqual0)"]
        Runtime["pallet-session and pallet-grandpa"]
    end

    subgraph Pallet["pallet-validator"]
        Lib["lib.rs (facade, storage, caches)"]
        Unsigned["unsigned.rs (pool gate, pre_dispatch)"]
        Session["session.rs (SessionManager, snapshots)"]
        Grandpa["grandpa/ (commits, votes, sets, forced window, equivocation)"]
        StateMod["state_challenge/mod.rs (schedule, proof window, fraud)"]
        Rewards["rewards.rs (qualification, payouts, circuit breakers)"]
        Escrow["escrow.rs (bonds, unbonding, slash)"]
        StateAlgo["state_challenge/algorithm.rs (storage-free 128-step walk)"]
    end

    Tx --> Lib
    Node --> Lib
    Node -.-> StateAlgo
    Runtime --> Session
    Runtime --> Grandpa

    Lib --> Unsigned
    Lib --> Escrow
    Lib --> Grandpa
    Lib --> StateMod

    Unsigned --> Grandpa
    Unsigned --> StateMod

    Session --> Rewards
    Session <--> Escrow
    Session --> Grandpa
    Session --> StateMod

    Rewards --> Escrow
    Grandpa --> Escrow
    StateMod --> Escrow
    StateMod --> StateAlgo
```

## Module Layout

| Path | Responsibility |
| --- | --- |
| `src/lib.rs` | Pallet facade (`Config`, storage, events, errors, hooks, dispatchables, `ProvideInherent`, `ValidateUnsigned`) and runtime adapter traits (`SessionInterface`, `GrandpaInterface`, `OnTreasuryDeposit`). |
| `src/types.rs` | Shared storage records, call input structs, inherent payloads, forced-window metadata, and eligibility enums. |
| `src/escrow.rs` | Bond deposits and top-ups, inactive issuance tracking, voluntary exits, rejoin cooldowns, session-aligned unbonding payouts, offline kicks, and 100% slashing. |
| `src/session.rs` | `pallet_session::SessionManager` hooks, sitting-session snapshot construction, duty-scope checks across session and GRANDPA sets, and consolidated `quality_status`. |
| `src/rewards.rs` | Per-session qualification checks, proportional reward distribution, and correlation-aware offline kicks with three safety circuit breakers. |
| `src/unsigned.rs` | Unsigned transaction pool admission, priority ranking, `valqual0` inherent pre-dispatch gating, and single-pass verification cache population. |
| `src/grandpa/ancestry.rs` | In-memory `CommitAncestryChain` and weighted `VoteGraph` GHOST validation supporting single voters and equivocator pairs. |
| `src/grandpa/commit.rs` | Candidate commit inherent classification, rate-limited GHOST and signature verification, and `AnchoredFinality` updates. |
| `src/grandpa/rotation.rs` | Genesis and per-session bond-weighted GRANDPA authority rotation for both standard and stalled forced changes. |
| `src/grandpa/sets.rs` | Active and enacted `SetId` tracking, `GrandpaAuthoritySets` persistence, and bounded eviction of finalized sets and historical sessions. |
| `src/grandpa/forced_window.rs` | Post-`note_stalled` forced-set window tracking, median clamping, superseded-set archiving, window rollover, and client `SetId` offset settlement. |
| `src/grandpa/resolution.rs` | Authority-set lookup across live, superseded, and discarded records by policy (`StallVote`, `EquivocationReport`, `OwnershipProof`). |
| `src/grandpa/votes.rs` | Individual precommit vote and stall-mode prevote classification and verification, epoch-scoped canonical hash caching, and bounded stall evidence pruning. |
| `src/grandpa/equivocation.rs` | Equivocation proof verification with single-pass caching, key-ownership proof generation, compromised-key banning, deduplication, and bounded retirement. |
| `src/state_challenge/algorithm.rs` | Storage-free 128-step `LayoutV1` state-trie random walk and staggered slot scheduling shared by the WASM runtime and native nodes. |
| `src/state_challenge/mod.rs` | Challenge scheduling, the three-block proof window, fraud-proof verification and slashing, and dispute-window pruning. |
| `src/try_state.rs` | `try-runtime` and test invariant suite verifying escrow balances, unbonding queues, validator queues, snapshots, GRANDPA sets, forced windows, and stall cache refcounts. |
| `src/weights.rs` | Benchmark-generated weights. The reference measurements for `submit_state_proof` and `clear_block_caches` include timestamp tracking costs. |
| `src/benchmarking/` | `frame-benchmarking` v2 worst-case benchmarks for extrinsics and per-block cache cleanup. |
| `src/mock.rs` & `src/tests/` | Mock runtime, deterministic ed25519 signers, in-memory `LayoutV1` tries, and unit test suites grouped by subsystem. |

## Calls and Intake Channels

| Channel | Calls | Notes |
| --- | --- | --- |
| Signed | `lock`, `request_exit`, `challenge_state_proof` | Join, top up, exit, or submit a fee-refunded fraud proof from an external watchdog. |
| Root | `force_slash_and_kick` | Slash and evict a bounded list of offending validators. |
| Unsigned pool | `submit_grandpa_vote`, `submit_stall_prevote`, `submit_state_proof` | Validated by `ValidateUnsigned` with operational dispatch priority and fork-aware pool rules. |
| Block inherent (`valqual0`) | `anchor_grandpa_commit`, `challenge_state_proof_unsigned` | Optional author inherent limited to one per block in `pre_dispatch`. |

## Runtime Integration

Wiring `pallet-validator` into a runtime requires four pieces.

- **Adapter traits.** Implement `SessionInterface` and `GrandpaInterface` to bridge `pallet-session`, `pallet-grandpa`, and `pallet-session::historical`. Implement `OnTreasuryDeposit` to resync inactive treasury issuance after slashes or unallocated reward transfers.
- **Session and GRANDPA hooks.** Wire `Pallet<T>` as `pallet_session::Config::SessionManager`. Forward `on_genesis_session` and `on_new_session` to `on_genesis_grandpa_session` and `on_new_grandpa_session`. Route GRANDPA equivocation reports through `check_equivocation_evidence` and `process_equivocation_evidence`.
- **Validator eligibility.** Configure `IdentityGate` for validator entry checks.
- **State proof window.** Set `StateChallengeMaxBlockDelay` to 3. A proof for block `H` can land in `H + 1`, `H + 2`, or `H + 3`, regardless of the time between blocks.
- **Node queries.** Expose read helpers such as `quality_status`, `challenges_at_block`, `unchallenged_state_proofs`, `classify_grandpa_vote`, `classify_stall_prevote`, `classify_anchor_inherent`, `grandpa_set_authorities`, and `protocol_limits` through runtime APIs. Reuse `state_challenge` and `CommitAncestryChain` in native node services.
