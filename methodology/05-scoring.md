# Scoring model

The model is deliberately simple and transparent, so teams can argue with its inputs
rather than its arithmetic. `tools/inventory_score.py` implements it exactly.

## Inputs per asset

**Exposure (E)**: what an adversary can collect today.

| Value | E | Meaning |
|---|--:|---|
| `none` | 0 | Never used, or only a hash of the public key is known |
| `offchain` | 1 | Public key shared with counterparties or services only |
| `onchain` | 2 | Public key on a public ledger or in public certificates |
| `harvestable` | 3 | Exposed as above and protecting long-lived secrets or value, or carried in recordable traffic |

**Replaceability (R)**: what it takes to move to a post-quantum scheme.

| Value | R | Meaning |
|---|--:|---|
| `pq-ready` | 0 | Post-quantum or hybrid already deployed |
| `config` | 1 | Configuration, library upgrade or key rotation |
| `migration` | 2 | Contract migration, funds movement, coordinated client upgrade |
| `immutable` | 3 | Immutable contract, hard fork or third party you cannot direct |

**Value (V)**: what an attacker gains.

| Value | V | Guide |
|---|--:|---|
| `low` | 1 | Little value, no privileged role |
| `medium` | 2 | Moderate funds or a limited role |
| `high` | 3 | Significant funds, user data or an important role |
| `critical` | 4 | Treasury, upgrade or admin control, bridge or validator keys |

**Lead time (L)**: months from decision to completion. Defaults to 6.

## Formula

```text
lead factor  F = 1.0                     if L <= 6
               = min(2.0, 1 + (L-6)/30)  otherwise
risk         = 0                         if R = 0 (pq-ready)
             = V × (E + R) × F           otherwise
```

| Risk | Priority | Meaning |
|---|---|---|
| ≥ 20 | P1 | Start now |
| ≥ 10 | P2 | Schedule this planning cycle |
| ≥ 5 | P3 | Track; fold into routine upgrades |
| > 0 | P4 | Low priority |
| 0 | done | Post-quantum or hybrid in place |

The maximum risk for one asset is `4 × (3 + 3) × 2 = 48`. The readiness score is

```text
readiness = 100 × (1 − Σ risk / (48 × number of assets))
```

## Limits

- The score covers only listed assets. A short inventory looks ready.
- Exposure and value are judgements. Record the reasoning in `notes` so a reviewer can
  challenge it.
- The model ranks; it does not predict when a quantum computer will exist.

The model is licensed CC BY 4.0. If you adapt it, credit Deep Guard and link to this
repository.
