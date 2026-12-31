# Phase 4: Implement and verify

**Goal:** a dated migration roadmap, and evidence that every new post-quantum component
is sound before it protects value.

**Output:** a completed [roadmap](../templates/migration-roadmap.md) and
[assessment report](../templates/assessment-report.md).

## 4.1 Choose algorithms

Use NIST-standardised algorithms, through maintained libraries that track the standards:

| Purpose | Algorithm | Standard |
|---|---|---|
| Key establishment | ML-KEM (usually hybrid, for example X25519MLKEM768) | FIPS 203 |
| Signatures, general purpose | ML-DSA | FIPS 204 |
| Signatures, conservative hash-based assumption | SLH-DSA | FIPS 205 |
| Signatures, compact | FN-DSA (Falcon) | FIPS 206, draft not yet published as of December 2026 |

On-chain, the choice is constrained by verification cost and signature size. Measure
both on the target chain before committing.

## 4.2 Plan a hybrid period

Accept classical and post-quantum signatures side by side during migration, and decide in
advance how the classical path is retired. A hybrid that never ends leaves the classical
path as the weakest link. Two common shapes:

- **Both required:** a transaction needs a classical and a post-quantum signature. Safe
  against a break of either scheme; costs more.
- **Either accepted, with a cut-off:** convenient for migration, but only as safe as the
  classical scheme until the cut-off date.

## 4.3 Domain separation

Post-quantum signature schemes such as ML-DSA and FN-DSA take a context string. Use a
fixed, documented context per purpose so a signature made for one system cannot be
replayed in another. Where an ecosystem standard exists, follow it; for example
[stellar-protocol #2099](https://github.com/stellar/stellar-protocol/pull/2099) is a
draft standard for ML-DSA context strings in Soroban authorization.

## 4.4 Verify before deploying

A new signature verifier is new attack surface. Before it protects value, check that it:

- accepts known-good signatures from an independent reference implementation;
- rejects non-canonical encodings of the same key or signature (malleability);
- rejects oversized or truncated inputs, and inputs of the wrong length;
- applies norm and range bounds exactly as specified, including at the boundary;
- rejects signatures made under a different mode, context or hash function;
- fits the platform's execution limits with margin.

For an example of this kind of test suite, see Deep Guard's
[future-falcon-verifier-cairo](https://github.com/Deep-Guard/future-falcon-verifier-cairo),
which runs the same adversarial cases against several Falcon verifiers on Starknet.

## 4.5 Report and repeat

Write up the results with the [report template](../templates/assessment-report.md):
scope, inventory coverage, score, priorities, roadmap, and what was not covered. Repeat
the assessment at least yearly, and whenever you add a chain, a vendor or a key holder.

Independent verification of post-quantum components, and an independent assessment
report for boards and counterparties, are part of Deep Guard's professional assessment:
contact security@deepguard.xyz.
