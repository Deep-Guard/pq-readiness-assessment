# Post-Quantum Readiness Assessment

_An open methodology, checklists, templates and tools for assessing how ready an
organisation, protocol or product is for the move to post-quantum cryptography. Built
for blockchain systems, usable anywhere._

By [Deep Guard](https://www.deepguard.xyz). Free to use and adapt under
[CC BY 4.0](#licence).

> [!IMPORTANT]
> This repository helps you run a **self-assessment**. It cannot see cryptography hidden
> in dependencies, vendors and hardware, and it is not independent. For a **full
> professional assessment**, contact Deep Guard at **security@deepguard.xyz**. See
> [what a professional assessment adds](PROFESSIONAL-ASSESSMENT.md).

## Why now

In December 2026 the NSA, CISA and the White House Office of the National Cyber Director
said they wanted to accelerate the post-quantum transition. DeFiLlama-based data put
roughly 28% of bitcoin's supply in addresses with exposed public keys, and Tatum's
tracker counted only 7 of 72 chains as quantum ready. Migrating keys, contracts and
integrations takes years, and every signed transaction already on-chain has revealed a
public key a future quantum computer could attack.

Background and sources:
[Post-Quantum Readiness Assessment: A Practical Framework for Blockchain Protocols](https://www.deepguard.xyz/research/post-quantum-readiness-assessment).

## The method in four phases

| Phase | Question | Start here |
|---|---|---|
| 1. Locate | What cryptography do we depend on? | [methodology/01-locate.md](methodology/01-locate.md) |
| 2. Assess | How exposed is it, and how hard to replace? | [methodology/02-assess.md](methodology/02-assess.md) |
| 3. Triage | What do we fix first? | [methodology/03-triage.md](methodology/03-triage.md) |
| 4. Implement and verify | How do we migrate safely, and prove it? | [methodology/04-implement-and-verify.md](methodology/04-implement-and-verify.md) |

The [overview](methodology/README.md) explains the scope, and the
[scoring model](methodology/05-scoring.md) explains how readiness is measured.

Not sure where you stand? Start with the 10-minute
[self-assessment checklist](checklists/self-assessment-checklist.md).

## What is in the repository

```text
methodology/        the four phases and the scoring model
checklists/         self-assessment, on-chain and vendor questionnaires
templates/          cryptographic inventory (YAML/JSON), migration roadmap, report
tools/              pqscan, inventory_score, tls_pq_check, key_exposure
action.yml          GitHub Action: scan on every push and pull request
examples/workflows/ a ready-to-copy workflow for your repository
tests/              unit tests and fixtures for the tools
```

## Tools

All tools are single Python files with no third-party dependencies (Python 3.10+).
PyYAML is only needed to read YAML inventories.

| Tool | Phase | What it does |
|---|---|---|
| [`pqscan.py`](tools/pqscan.py) | Locate | Finds ECDSA, EdDSA, RSA, ECDH and DH in Solidity, Cairo, Rust, Go, TypeScript, Python, Java, Move and config files; flags private key headers; notes post-quantum algorithms already present. Markdown, JSON or SARIF output. |
| [`tls_pq_check.py`](tools/tls_pq_check.py) | Locate | Checks whether your TLS endpoints negotiate hybrid post-quantum key exchange (X25519MLKEM768), and reports the certificate signature algorithm. Needs OpenSSL 3.5+. |
| [`key_exposure.py`](tools/key_exposure.py) | Assess | Checks whether EVM or Bitcoin addresses have already revealed their public keys on-chain. |
| [`inventory_score.py`](tools/inventory_score.py) | Triage | Validates your inventory, ranks every asset P1 to P4, and computes a readiness score out of 100. |

```bash
# Phase 1: scan a repository and check your endpoints
python3 tools/pqscan.py ../my-protocol --output pqscan-report.md
python3 tools/tls_pq_check.py api.example.org

# Phase 2: check whether treasury and admin addresses have exposed public keys
python3 tools/key_exposure.py evm --rpc https://your-rpc.example 0xYourAddress
python3 tools/key_exposure.py btc bc1q...

# Phase 3: score your inventory (copy templates/crypto-inventory.yml first)
python3 tools/inventory_score.py templates/crypto-inventory.example.json
```

Only scan systems and endpoints you own or are authorised to test.

## Use it in CI

Copy [`examples/workflows/pq-readiness.yml`](examples/workflows/pq-readiness.yml) into
`.github/workflows/` in your repository. On every push, pull request and weekly it:

- scans the repository and shows findings in **GitHub code scanning** (Security tab);
- writes a summary to the job page;
- optionally scores your cryptographic inventory and fails below a minimum score;
- optionally blocks pull requests that add new classical cryptography (`fail-on: high`).

Or use the action directly:

```yaml
- uses: actions/setup-python@v5
  with:
    python-version: "3.12"
- uses: Deep-Guard/pq-readiness-assessment@main   # pin a release or commit in production
  id: pq
  with:
    path: .
    fail-on: none
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.pq.outputs.sarif-file }}
```

## Limitations

- `pqscan` is pattern-based. It finds candidates and can match comments or dead code; it
  misses cryptography inside dependencies, remote services and hardware.
- The readiness score only covers assets in your inventory. A short inventory looks
  ready.
- Checklists cannot replace testing. Post-quantum verifiers in particular need
  adversarial and conformance testing before they protect value.

These are the gaps a professional assessment closes. Contact security@deepguard.xyz.

## Related Deep Guard work

- [future-falcon-verifier-cairo](https://github.com/Deep-Guard/future-falcon-verifier-cairo):
  FN-DSA verification for Starknet accounts and a conformance suite for Cairo Falcon
  verifiers, a worked example of Phase 4.
- [stellar-protocol #2099](https://github.com/stellar/stellar-protocol/pull/2099): draft
  SEP for ML-DSA context strings in Soroban authorization.

## References

- CISA, NSA and NIST, [Quantum-Readiness: Migration to Post-Quantum Cryptography](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography).
- Australian Signals Directorate, [Post-quantum questions to ask your vendors](https://media.defense.gov/2026/Nov/04/2004022835/-1/-1/0/POST_QUANTUM_QUESTIONS_TO_ASK_YOUR_VENDORS.PDF), November 2026.
- NIST, [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final), 2024; FIPS 206 (FN-DSA) in development.
- Palo Alto Networks, [NIST Post-Quantum Readiness Checklist](https://www.paloaltonetworks.com/network-security/nist-readiness-checklist).
- Fortinet, [How to conduct a quantum risk assessment](https://www.fortinet.com/resources/articles/quantum-risk-assessment).
- Secria, [Post-quantum readiness assessment: a scored checklist](https://secria.me/blog/post-quantum-readiness-assessment/).
- SOCRadar, [Post-Quantum Readiness Assessment](https://socradar.io/free-tools/post-quantum-readiness-checker); DigiCert, [PQC Checker](https://www.digicert.com/pqc-checker).
- [AdaptivePQC](https://arxiv.org/pdf/2612.09245v1.pdf) (arXiv 2612.09245); [Full-Stack Knowledge Graph and LLM Framework for Post-Quantum Cyber Readiness](https://arxiv.org/pdf/2601.03504.pdf) (arXiv 2601.03504); [Can You Track Your Post-Quantum Migration?](https://arxiv.org/html/2612.35590) (arXiv 2612.35590).
- Tatum, [Quantum Readiness by Chain](https://apps.tatum.io/quantum-readiness); CoinGecko, [How Quantum-Ready Are the World's Leading Blockchains?](https://www.coingecko.com/learn/blockchain-quantum-readiness-2026); The Block, [How the Crypto Industry Is Preparing for the Quantum Era](https://www.theblock.co/research/intelligence/crypto-industry-preparing-for-quantum-era-456700).

## Licence

- **Methodology, checklists, templates and documentation:**
  [Creative Commons Attribution 4.0 International (CC BY 4.0)](LICENSE). You may share
  and adapt them, including commercially, provided you credit **Deep Guard**, link to
  this repository, and indicate changes. Suggested credit:
  _"Based on the Deep Guard Post-Quantum Readiness Assessment
  (github.com/Deep-Guard/pq-readiness-assessment), CC BY 4.0."_
- **Tools, GitHub Action and workflows** (`tools/`, `tests/`, `action.yml`,
  `.github/`, `examples/`): [MIT](LICENSE-CODE).

The Deep Guard name and logo are not licensed for use beyond the attribution above.
Using this material does not make an assessment a Deep Guard assessment; only
assessments performed by Deep Guard may be described that way.

## Contact

Professional assessments, questions and partnerships: **security@deepguard.xyz**.
