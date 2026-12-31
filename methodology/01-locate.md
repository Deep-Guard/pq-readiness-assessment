# Phase 1: Locate

**Goal:** a written inventory of every asset that depends on quantum-vulnerable
public-key cryptography, with an owner for each.

**Output:** a completed [`templates/crypto-inventory.yml`](../templates/crypto-inventory.yml).

## 1.1 Start from people, not code

List the teams that hold keys or run infrastructure: engineering, operations, treasury,
infrastructure, bridge or validator operators, and the vendors each one relies on. Ask
each team what it signs, what it encrypts and what it connects to. Many keys (a
treasury multisig, a custodian account, an oracle signer) never appear in source code.

## 1.2 Scan code and configuration

Run the scanner on every repository you control, including infrastructure-as-code:

```bash
python3 tools/pqscan.py path/to/repo --format markdown --output pqscan-report.md
```

It finds direct uses of ECDSA, EdDSA, RSA, ECDH and finite-field Diffie-Hellman in
Solidity, Cairo, Rust, Go, TypeScript, Python, Java, Move and common configuration files,
plus private key headers and any post-quantum algorithms already present. Each finding
is a candidate: confirm it, then record the asset it belongs to.

To run it on every pull request and see results in GitHub code scanning, use the
[example workflow](../examples/workflows/pq-readiness.yml).

## 1.3 Check network endpoints

For each public and internal TLS endpoint you operate (and only those you are
authorised to test):

```bash
python3 tools/tls_pq_check.py api.example.org rpc.example.org:8443
```

It reports whether the endpoint negotiates hybrid post-quantum key exchange
(X25519MLKEM768 by default), the TLS version, and the certificate's signature algorithm.
It needs OpenSSL 3.5 or later. Free hosted scanners such as
[SOCRadar's](https://socradar.io/free-tools/post-quantum-readiness-checker) and
[DigiCert's PQC Checker](https://www.digicert.com/pqc-checker) are useful
cross-checks for public endpoints.

Record SSH, VPN and mail separately. Their key exchange and host keys are usually
configured in different places from TLS.

## 1.4 Record on-chain assets

For each chain you deploy on, list:

- every externally owned account that holds value or a privileged role;
- every contract that verifies a signature (permits, meta-transactions, account
  contracts, bridges, oracles, off-chain order books), and whether it is upgradeable;
- every smart-contract wallet and the keys that control it.

## 1.5 Record vendors

List each vendor that holds keys, signs, encrypts or terminates TLS for you: custodians,
wallet and key-management providers, RPC providers, cloud HSM and KMS, CDNs. Send each
one the [vendor questionnaire](../checklists/vendor-questionnaire.md).

## Done when

- every repository has been scanned and each finding is either an inventory entry or
  dismissed with a reason;
- every endpoint you operate has been checked;
- every key holder and vendor has been asked, and their answers recorded;
- each inventory entry has an owner.

Inventories are rarely complete on the first pass. Dependency and vendor tracing is the
part a professional assessment adds most often: contact security@deepguard.xyz.
