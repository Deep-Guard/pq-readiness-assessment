# Phase 3: Triage

**Goal:** a prioritised register that tells each owner what to start first.

**Output:** a risk report from `inventory_score`, agreed with the asset owners.

## 3.1 Score the inventory

```bash
python3 tools/inventory_score.py templates/crypto-inventory.yml --output readiness-report.md
```

Each asset gets a risk value and a priority (P1 to P4, or `done`), and the inventory gets
an overall readiness score from 0 to 100. The model is in [05-scoring.md](05-scoring.md):
risk grows with value, exposure and replaceability, and with lead time beyond six months.

## 3.2 Review the ranking with owners

The score is a ranking aid, not a verdict. Walk through the P1 and P2 items with their
owners and adjust inputs where the score is wrong for a reason the model cannot see, for
example a key that is about to be retired. Record the reason in the entry's `notes`.

## 3.3 Group into workstreams

Assets often share a fix. Group them so the roadmap has a handful of workstreams rather
than dozens of items:

- **Rotate and re-key:** exposed keys that can move to fresh addresses now, as an interim
  step, and to post-quantum keys later.
- **Network:** enable hybrid ML-KEM key exchange on TLS, SSH and VPN endpoints.
- **Contracts:** upgradeable signature checks; for immutable ones, plan the migration
  path (new contracts, user migration, deprecation).
- **Accounts and wallets:** post-quantum or hybrid account contracts where the chain
  allows it.
- **Vendors:** contractual commitments and dates for each vendor-held asset.
- **Data:** re-encrypt long-lived archives with hybrid key wrapping.

## 3.4 Track the score

Re-score after each workstream milestone and at a fixed interval. The readiness score
only covers listed assets, so pair it with the inventory's coverage: an inventory that
grows will lower the score, and that is progress, not regression.

Research on readiness metrics is moving quickly; see for example
[AdaptivePQC](https://arxiv.org/pdf/2612.09245v1.pdf) and a
[composite Post-Quantum Readiness Index](https://arxiv.org/pdf/2601.03504.pdf).
[Fortinet's quantum risk assessment guide](https://www.fortinet.com/resources/articles/quantum-risk-assessment)
describes a phased remediation roadmap that maps onto the workstreams above.
