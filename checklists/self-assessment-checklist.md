# Self-assessment checklist

A quick way to see where you stand before starting the full method. Answer each
question honestly; a "no" or "don't know" points to the phase to start with.

## Inventory (Phase 1)

- [ ] We have a written list of every key that holds value or a privileged role.
- [ ] We know which signature scheme each key uses.
- [ ] We have scanned every repository we control for classical public-key cryptography.
- [ ] We know which of our contracts verify signatures, and whether each is upgradeable.
- [ ] We have checked every TLS, SSH and VPN endpoint we operate for hybrid post-quantum key exchange.
- [ ] We know which vendors hold keys, sign or encrypt on our behalf.
- [ ] Every inventory entry has a named owner.

## Exposure (Phase 2)

- [ ] We know which of our addresses have already exposed their public keys on-chain.
- [ ] We know which of our data must stay confidential for more than five years.
- [ ] We know whether that data has crossed networks with classical key exchange.

## Replaceability (Phase 2)

- [ ] We know which signature checks are hard-coded or in immutable contracts.
- [ ] We know whether each chain we use lets accounts choose their own signature scheme.
- [ ] Our vendors have answered post-quantum questions in writing.

## Plan (Phases 3 and 4)

- [ ] We have a prioritised list of what to migrate first.
- [ ] The plan has dates, owners and a hybrid period with a defined end.
- [ ] Any post-quantum verifier we plan to deploy will be tested against adversarial
      inputs and reviewed independently before it protects value.
- [ ] We will repeat the assessment at least once a year.

## Result

- **All checked:** run the scoring tool to track progress, and consider an independent
  review.
- **Gaps in inventory or exposure:** start at [Phase 1](../methodology/01-locate.md).
- **Inventory done, no plan:** start at [Phase 3](../methodology/03-triage.md).

For an independent assessment, contact Deep Guard at security@deepguard.xyz.
