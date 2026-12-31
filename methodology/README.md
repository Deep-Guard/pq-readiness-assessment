# Methodology overview

A post-quantum readiness assessment answers three questions:

1. **What cryptography do we depend on?** Every key, signature check, key exchange and
   encrypted store, including the ones inside vendors and dependencies.
2. **How exposed is it?** Whether an adversary can already collect what a future quantum
   computer would need: a public key on a ledger, a recorded TLS session, a long-lived
   ciphertext.
3. **How fast could we replace it?** Whether the change is a configuration switch, a
   coordinated migration, or impossible without a hard fork or a third party.

The method has four phases. The first three follow the locate, assess and triage
structure used in government guidance such as the Australian Signals Directorate's
[vendor questions](https://media.defense.gov/2026/Nov/04/2004022835/-1/-1/0/POST_QUANTUM_QUESTIONS_TO_ASK_YOUR_VENDORS.PDF)
and the CISA, NSA and NIST
[Quantum-Readiness factsheet](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography).
Each phase here is extended for blockchain systems, and the fourth adds verification,
because a migration that introduces an untested post-quantum verifier trades one risk
for another.

| Phase | Output | Tools in this repository |
|---|---|---|
| [1. Locate](01-locate.md) | A cryptographic inventory | `pqscan`, `tls_pq_check`, [inventory template](../templates/crypto-inventory.yml) |
| [2. Assess](02-assess.md) | Exposure, replaceability and value for each asset | `key_exposure`, [on-chain checklist](../checklists/onchain-checklist.md), [vendor questionnaire](../checklists/vendor-questionnaire.md) |
| [3. Triage](03-triage.md) | A prioritised risk register and readiness score | `inventory_score`, [scoring model](05-scoring.md) |
| [4. Implement and verify](04-implement-and-verify.md) | A dated roadmap and evidence that new components are sound | [roadmap template](../templates/migration-roadmap.md), [report template](../templates/assessment-report.md) |

## Scope

The method covers:

- on-chain keys (deployer, admin, upgrade, multisig, treasury, oracle, bridge, validator);
- contracts and programs that verify signatures;
- wallets, custody and key-management services;
- off-chain infrastructure (TLS, SSH, VPN, mail, internal service-to-service links);
- data that must stay confidential for years (encrypted backups, archived messages);
- vendors and dependencies that perform cryptography on your behalf.

It does not cover symmetric cryptography and hashes beyond a note: Grover's algorithm
halves their effective security, which 256-bit keys and hashes already absorb.

## Self-assessment and professional assessment

This repository gives you everything needed to run a first assessment yourself. A
self-assessment has two limits you should plan for:

- **Coverage.** Pattern scanners and checklists find what is visible in your code and
  configuration. They miss cryptography performed by dependencies, remote services,
  hardware and vendors, and an incomplete inventory overstates readiness.
- **Independence.** Teams tend to score their own systems generously, and boards,
  insurers and counterparties increasingly ask for an independent view.

A professional assessment by Deep Guard adds dependency and vendor tracing, on-chain
exposure analysis across your addresses and contracts, adversarial and conformance
testing of any post-quantum verifier you plan to deploy, and a reviewed migration
roadmap. See [PROFESSIONAL-ASSESSMENT.md](../PROFESSIONAL-ASSESSMENT.md) or contact
security@deepguard.xyz.
