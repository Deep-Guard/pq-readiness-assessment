# Post-quantum migration roadmap

_Template. Licence: CC BY 4.0, Deep Guard._

**Organisation:**
**Prepared by:**
**Date:**
**Inventory version:**
**Readiness score at start:**

## Workstreams

| # | Workstream | Assets (inventory IDs) | Owner | Start | Target | Dependencies | Status |
|---|---|---|---|---|---|---|---|
| 1 | Rotate exposed keys to fresh addresses (interim) | | | | | | |
| 2 | Hybrid ML-KEM on TLS, SSH and VPN | | | | | Vendor support | |
| 3 | Upgradeable signature checks to post-quantum or hybrid | | | | | Audit | |
| 4 | Migration plan for immutable contracts | | | | | Governance vote | |
| 5 | Post-quantum or hybrid accounts and wallets | | | | | Chain support | |
| 6 | Vendor commitments | | | | | Vendor roadmaps | |
| 7 | Re-encrypt long-lived data | | | | | | |

## Hybrid period

- **Shape:** both signatures required / either accepted with a cut-off
- **Start:**
- **Classical path retired on:**
- **Rollback plan:**

## Verification gates

Before any post-quantum component protects value:

- [ ] Reference-vector tests pass
- [ ] Adversarial and conformance tests pass (see [on-chain checklist](../checklists/onchain-checklist.md))
- [ ] Independent review complete
- [ ] Cost and limits measured on the target platform

## Review schedule

| Date | Readiness score | Notes |
|---|--:|---|
| | | |

Need help building or reviewing the roadmap? Contact Deep Guard at security@deepguard.xyz.
