# Phase 2: Assess

**Goal:** for every inventoried asset, record how exposed it is, how hard it is to
replace, and what it protects.

**Output:** the `exposure`, `replaceability`, `value` and `lead_time_months` fields of
each inventory entry. Definitions are in [05-scoring.md](05-scoring.md).

## 2.1 Exposure

Ask what an adversary can collect today for use against this asset later.

- **Public keys on a ledger.** An address that has never signed reveals only a hash of
  its public key. After its first signature the key itself is public forever. Check each
  address with:

  ```bash
  python3 tools/key_exposure.py evm --rpc https://your-rpc.example ADDRESS ...
  python3 tools/key_exposure.py btc ADDRESS ...
  ```

  Taproot outputs and Bitcoin P2PK outputs expose their key even before spending.
  Smart-contract wallets have no key of their own: assess the keys of their signers.
- **Recorded traffic.** Sessions that used classical key exchange can be recorded now and
  decrypted later ("harvest now, decrypt later"). Anything secret in those sessions is
  exposed for as long as it stays valuable.
- **Long-lived ciphertext.** Encrypted backups and archives protected by RSA or ECDH key
  wrapping are exposed for their whole retention period.

## 2.2 Replaceability

Ask what it takes to move this asset to a post-quantum or hybrid scheme.

| Situation | Replaceability |
|---|---|
| Post-quantum or hybrid already deployed | `pq-ready` |
| A library upgrade, configuration change or key rotation | `config` |
| A contract migration, moving funds, or a coordinated client and wallet upgrade | `migration` |
| An immutable contract, a hard fork, or a vendor you cannot direct | `immutable` |

Questions that decide it on-chain:

- Is the signature check hard-coded (for example `ecrecover` in an immutable contract),
  or behind an upgradeable proxy or a pluggable verifier?
- Does the chain let accounts choose their own signature scheme (account abstraction on
  Starknet, ERC-4337 or similar), or does it need a protocol change first?
- Do users or counterparties hold signatures or approvals that will outlive a migration?

## 2.3 Value and lead time

- **Value:** what an attacker gains if this asset falls: funds controlled, privileged
  roles, data confidentiality, or the ability to forge messages others rely on. Use the
  tiers in [05-scoring.md](05-scoring.md).
- **Lead time:** a realistic estimate of months from decision to completion, including
  audits, governance votes, vendor timelines and user migration.

## 2.4 Vendors

Score vendor-held assets from the vendor's written answers to the
[questionnaire](../checklists/vendor-questionnaire.md). A vendor with no post-quantum
roadmap makes the asset `immutable` from your point of view until it publishes one.

## 2.5 Scored checklists as a cross-check

Public checklists are a useful second opinion on coverage, for example
[Palo Alto Networks' NIST readiness checklist](https://www.paloaltonetworks.com/network-security/nist-readiness-checklist)
(cryptographic visibility, long-lived data, vendor dependencies, governance) and
[Secria's scored checklist](https://secria.me/blog/post-quantum-readiness-assessment/).
Work through [our on-chain checklist](../checklists/onchain-checklist.md) for the
blockchain-specific items they do not cover.
