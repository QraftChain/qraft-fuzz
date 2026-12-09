# QRAFT fuzz harnesses

The harnesses we use to attack our own Solana programs. They load the **exact mainnet binaries** into [LiteSVM](https://github.com/LiteSVM/litesvm) and throw adversarial transactions at them.

| Program | Mainnet | Source |
|---|---|---|
| PQ Aggregator | `ABuxTFJyNHCoH9cAvGRhz1PJWwAPQKVF4HZ41EtAAkbg` | [qraft-pq-aggregator](https://github.com/QraftChain/qraft-pq-aggregator) |
| PQ Multisig | `SGJLUQV912tLsttFp4haSvqSEuJjk8qEVXVw1rZpj2x` | [qraft-pq-multisig](https://github.com/QraftChain/qraft-pq-multisig) |

This is internal testing, **not an audit**. Passing these harnesses does not prove the programs are free of bugs. If you find something, please tell us.

## Setup

Binaries are not committed. `fetch-programs.sh` dumps them from mainnet with the Solana CLI and builds the mock venue:

```sh
./fetch-programs.sh
```

It writes `aggregator/qraft_pq_agg.so`, `aggregator/cpamm.so` (Meteora DAMM v2), `aggregator/dlmm.so` (Meteora DLMM), `aggregator/mock_venue.so` and `multisig/qraft_pq_gov.so`. You can check the two QRAFT binaries against the hashes in each program's README.

## Aggregator

`aggregator/harness` (Rust 1.97+, litesvm 0.18). The world setup runs the real `init_config`, `create_vault` and a real SLH-DSA-SHA2-128s signed `SetSession` through stage, upload, verify and execute.

| Test | What it does | Default size |
|---|---|---|
| `fuzz_a` | Random transactions from an attacker holding neither key: every tag, random data, real and fake accounts, a victim's half-uploaded stage. Checks that no protected account ever changes. | `ITERS=120000` |
| `fuzz_b` | Session-key routes with wrong signers, expired sessions, budget and floor edges, venues not allowlisted, substituted fee accounts, and a hostile venue. A model of the signed policy predicts which cases must fail. | `ITERS=150000` |
| `fuzz_c` | Deterministic staged-flow checks: replay, stale nonce, deadlines, other payers, truncated uploads, bit-flipped signatures and actions, wrong key or context, cross-network replay. | fixed |
| `fuzz_d` | Fee and amount arithmetic against an exact oracle, including fee rounding and `u64` edges. | `ITERS=150000` |
| `modes` | The hostile mock venue: honest swap, sets a delegate, sets a close authority, pays nothing, re-enters the aggregator, over-pulls input. | fixed |

```sh
cd aggregator/harness
ITERS=400000 SEED=4242 cargo test --release --test fuzz_a -- --nocapture
```

The mock venue (`aggregator/mock-venue`) is loaded at the Jupiter address. It is test-only code and is never deployed.

## Multisig

`multisig/harness` (Rust 1.90+, litesvm 0.6.1). Property tests for the staged SLH-DSA-SHA2-128f approval flow: forged and mutated approvals, stage hijacking between signers and proposals, duplicate signers, timelock bypass, upgrading the wrong program, and positive controls.

```sh
cd multisig/harness
cargo test --release -- --nocapture --test-threads=2
```

## Results of our runs

On the exact mainnet binaries, December 2026:

- Aggregator: about 1.3M cases (400k attacker transactions, 500k session routes, 195 staged checks, 400k arithmetic routes). No protected account changed, no case the policy forbids succeeded, and the program agreed with the oracle on every route.
- Multisig: about 60,000 fuzzed transactions and 320 targeted cases. All attacks were rejected and the positive controls passed.

## License

Apache License 2.0. See [LICENSE](LICENSE). Copyright 2026 QRAFT.
