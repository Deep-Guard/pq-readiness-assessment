# On-chain checklist

Blockchain-specific items that general enterprise checklists do not cover. Use it during
[Phase 2](../methodology/02-assess.md).

## Keys and accounts

- [ ] For each address that holds value or a role, we know whether it has signed a
      transaction (public key exposed). Tool: `tools/key_exposure.py`.
- [ ] Bitcoin holdings in Taproot or P2PK outputs are recorded as exposed even if unspent.
- [ ] Reused addresses have been identified; value has been or will be moved to fresh
      addresses as an interim step.
- [ ] For every smart-contract wallet (Safe, ERC-4337, Starknet, Soroban accounts), the
      signer keys are in the inventory, not just the wallet address.
- [ ] Deployer keys that still hold roles (proxy admin, owner, minter) are recorded at
      the value of the role, not the balance.

## Contracts and programs

- [ ] Every signature check is listed: `ecrecover`, `ECDSA.recover`, EIP-712 permits,
      meta-transactions, off-chain order signing, oracle reports, bridge attestations.
- [ ] For each check we know whether it can be upgraded, and by whom.
- [ ] Long-lived signed approvals (permits with far deadlines, standing orders) are
      identified; they can be forged later if the signer's key is exposed.
- [ ] Contracts that hard-code a signer address are identified.

## Bridges, oracles and validators

- [ ] Validator, guardian, relayer and oracle signing schemes are listed with their
      thresholds.
- [ ] We know the bridge's or oracle's own post-quantum plan, in writing.

## Chain and platform

- [ ] For each chain, we know whether accounts can adopt a post-quantum scheme without a
      protocol change (account abstraction) or must wait for a fork.
- [ ] We track the chain's published post-quantum roadmap and dates.
- [ ] We know the verification cost and signature size of candidate post-quantum schemes
      on each chain, measured, not estimated.

## Post-quantum verifiers you deploy or depend on

- [ ] Accept genuine signatures from an independent reference implementation.
- [ ] Reject non-canonical encodings of keys and signatures.
- [ ] Reject oversized, truncated and wrong-length inputs.
- [ ] Apply norm and range bounds exactly at the specified boundary.
- [ ] Reject signatures made under another mode, context or hash function.
- [ ] Use a fixed, documented context string per purpose.
- [ ] Have been reviewed by an independent auditor.

Verifier conformance testing is a specialist area. Deep Guard publishes an example suite
at [future-falcon-verifier-cairo](https://github.com/Deep-Guard/future-falcon-verifier-cairo)
and performs it as part of professional assessments: security@deepguard.xyz.
