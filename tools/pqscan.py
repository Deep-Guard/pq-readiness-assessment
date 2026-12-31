#!/usr/bin/env python3
"""pqscan: find quantum-vulnerable cryptography in a source tree.

A first-pass inventory aid for Phase 1 (Locate) of the assessment. It searches source,
configuration and contract files for uses of classical public-key cryptography (ECDSA,
EdDSA, RSA, ECDH, finite-field DH) that Shor's algorithm breaks, and notes where
post-quantum algorithms already appear.

It is pattern-based, so it finds candidates, not proof: it misses indirect uses (a
dependency that signs on your behalf, a remote KMS, a hardware wallet) and can match
comments or dead code. Use its output to start the inventory, then confirm each item by
hand. A professional assessment traces those indirect uses: contact security@deepguard.xyz.

Usage:
    python3 tools/pqscan.py PATH [--format markdown|json|sarif] [--output FILE]
                                 [--fail-on none|info|medium|high]

Standard library only. Exit code 1 when a finding at or above --fail-on is present.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path

VERSION = "0.1.0"
TOOL_URI = "https://github.com/Deep-Guard/pq-readiness-assessment"

SKIP_DIRS = {
    ".git", "node_modules", "target", "dist", "build", "out", "vendor", ".venv", "venv",
    "__pycache__", ".next", ".snfoundry_cache", "coverage", ".tox", ".mypy_cache",
}
MAX_FILE_BYTES = 2_000_000

SEVERITY_ORDER = {"info": 0, "medium": 1, "high": 2}


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str  # signature | key-exchange | encryption | key-material | post-quantum
    severity: str  # high | medium | info
    pattern: re.Pattern
    extensions: tuple[str, ...]
    advice: str


def rule(id, name, category, severity, regex, extensions, advice):
    return Rule(id, name, category, severity, re.compile(regex), tuple(extensions), advice)


SIG = "Signature scheme broken by Shor's algorithm. Record the key, its owner and whether its public key is exposed; plan a post-quantum or hybrid replacement (ML-DSA, FN-DSA or SLH-DSA)."
KEX = "Key exchange broken by Shor's algorithm and exposed to harvest-now, decrypt-later. Prefer hybrid ML-KEM (for example X25519MLKEM768) where the protocol allows."
ENC = "Public-key encryption broken by Shor's algorithm. Data encrypted today can be stored and decrypted later; assess its required lifetime."
KEY = "Classical private key material in the repository. Rotate it if it is real, and record it in the inventory either way. The scanner never prints key contents."
PQ = "Post-quantum algorithm in use. Record it as a strength, and check the implementation is a maintained, standards-tracking library."

SOL = (".sol",)
CAIRO = (".cairo",)
RUST = (".rs", ".toml")
GO = (".go", ".mod")
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json")
PY = (".py", ".txt", ".toml", ".cfg")
MOVE = (".move",)
JAVA = (".java", ".kt", ".gradle", ".xml")
CONF = (".conf", ".cnf", ".yaml", ".yml", ".ini", ".env", ".cfg", "sshd_config", "ssh_config", ".tf")
ANY_TEXT = SOL + CAIRO + RUST + GO + JS + PY + MOVE + JAVA + CONF + (".pem", ".key", ".md")

RULES: list[Rule] = [
    # Smart contracts
    rule("PQ001", "ecrecover / ECDSA recovery (Solidity)", "signature", "high",
         r"\becrecover\s*\(|\bECDSA\.(recover|tryRecover)\b|\bSignatureChecker\b", SOL, SIG),
    rule("PQ002", "secp256r1 / P-256 verification (Solidity)", "signature", "high",
         r"\bP256\.(verify|verifyNative)\b|\bsecp256r1\b|0x0{37}100\b", SOL, SIG),
    rule("PQ003", "STARK-curve or secp ECDSA (Cairo)", "signature", "high",
         r"\bcheck_ecdsa_signature\b|\bsecp256k1\b|\bsecp256r1\b|\bverify_eth_signature\b|\brecover_public_key\b", CAIRO, SIG),
    rule("PQ004", "Soroban / Move classical signature host functions", "signature", "high",
         r"\bed25519_verify\b|\bverify_sig_ed25519\b|\brecover_key_ecdsa_secp256k1\b|\bsecp256k1_recover\b|\bsecp256r1_verify\b|\becdsa_k1::|\bed25519::verify\b",
         RUST + MOVE, SIG),
    # Rust
    rule("PQ010", "Rust classical signature crates", "signature", "high",
         r"\b(k256|p256|p384|ed25519_dalek|ed25519-dalek|secp256k1|libsecp256k1|ecdsa)\b\s*(=|::)", RUST, SIG),
    rule("PQ011", "Rust RSA / X25519 crates", "key-exchange", "high",
         r"\b(x25519_dalek|x25519-dalek|rsa)\b\s*(=|::)", RUST, KEX),
    # Go
    rule("PQ020", "Go classical signatures", "signature", "high",
         r"\"crypto/(ecdsa|ed25519|rsa)\"|secp256k1", GO, SIG),
    rule("PQ021", "Go classical key exchange", "key-exchange", "high",
         r"\"crypto/ecdh\"|curve25519\.X25519|tls\.CurveP256|tls\.X25519\b", GO, KEX),
    # JavaScript / TypeScript
    rule("PQ030", "JS/TS secp256k1 and EdDSA libraries", "signature", "high",
         r"@noble/secp256k1|@noble/ed25519|@noble/curves/(secp256k1|ed25519|p256|nist)|\"elliptic\"|'elliptic'|\btweetnacl\b|\becpair\b|tiny-secp256k1",
         JS, SIG),
    rule("PQ031", "JS/TS wallet signing and recovery", "signature", "high",
         r"\b(verifyMessage|verifyTypedData|recoverAddress|recoverPublicKey|signMessage|signTypedData|personal_sign|eth_signTypedData)\b",
         JS, SIG),
    rule("PQ032", "Node crypto classical key generation / exchange", "key-exchange", "medium",
         r"generateKeyPair(Sync)?\(\s*['\"](rsa|ec|ed25519|x25519|dh)['\"]|createECDH\(|createDiffieHellman\(",
         JS, KEX),
    # Python
    rule("PQ040", "Python classical signature libraries", "signature", "high",
         r"asymmetric\s+import\s+.*\b(ec|ed25519|ed448|dsa)\b|asymmetric\.(ec|ed25519|ed448|dsa)\b|^\s*(import|from)\s+(ecdsa|coincurve|nacl\.signing)\b|\beth_account\b|\bpy_ecc\b",
         PY, SIG),
    rule("PQ041", "Python RSA / X25519 / DH", "key-exchange", "high",
         r"asymmetric\s+import\s+.*\b(rsa|x25519|x448|dh)\b|asymmetric\.(rsa|x25519|x448|dh)\b|^\s*(import|from)\s+rsa\b",
         PY, KEX),
    # Java / Kotlin
    rule("PQ050", "JCA classical algorithms", "signature", "high",
         r"(Signature|KeyPairGenerator|KeyAgreement|Cipher)\.getInstance\(\s*\"(SHA\d+withECDSA|SHA\d+withRSA|Ed25519|EC|RSA|ECDH|XDH|X25519|DH)",
         JAVA, SIG),
    # Configuration and protocols
    rule("PQ060", "SSH classical host or user keys", "signature", "medium",
         r"\b(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp\d{3})\b", CONF + (".pub",), SIG),
    rule("PQ061", "TLS configuration without hybrid post-quantum groups", "key-exchange", "medium",
         r"\b(ssl_ecdh_curve|ssl_protocols|ssl_conf_command\s+Groups|Curves(List)?|ecdhCurve|ECDHCurve)\b", CONF, KEX),
    rule("PQ062", "RSA public-key encryption", "encryption", "medium",
         r"\bRSA[-_]?OAEP\b|\bRSA/ECB/|\bPKCS1_OAEP\b|\brsa\.encrypt\(", ANY_TEXT, ENC),
    rule("PQ070", "Classical private key material", "key-material", "high",
         r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", ANY_TEXT, KEY),
    # Post-quantum (positive signals)
    rule("PQ900", "Post-quantum algorithm present", "post-quantum", "info",
         r"(?i)\b(ml[-_]?dsa|ml[-_]?kem|fn[-_]?dsa|slh[-_]?dsa|dilithium|kyber|falcon(512|1024|_512|_1024|-512|-1024)|sphincs|X25519MLKEM768|SecP256r1MLKEM768|mlkem768)\b",
         ANY_TEXT, PQ),
]


@dataclass
class Finding:
    rule_id: str
    name: str
    category: str
    severity: str
    path: str
    line: int
    snippet: str


def applies(rule_: Rule, path: Path) -> bool:
    name = path.name
    return any(name.endswith(ext) for ext in rule_.extensions)


def scan_file(path: Path, root: Path) -> list[Finding]:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return []
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    active = [r for r in RULES if applies(r, path)]
    if not active:
        return []
    findings = []
    rel = path.relative_to(root).as_posix()
    for lineno, line in enumerate(text.splitlines(), 1):
        for r in active:
            if r.pattern.search(line):
                snippet = line.strip()
                if r.category == "key-material":
                    snippet = "[private key header, contents not shown]"
                findings.append(Finding(r.id, r.name, r.category, r.severity, rel, lineno, snippet[:160]))
    return findings


def scan(root: Path) -> list[Finding]:
    root = root.resolve()
    if root.is_file():
        return scan_file(root, root.parent)
    out: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            out.extend(scan_file(Path(dirpath) / fn, root))
    return out


def summarize(findings: list[Finding]) -> dict:
    by_cat: dict[str, int] = {}
    files: set[str] = set()
    for f in findings:
        by_cat[f.category] = by_cat.get(f.category, 0) + 1
        if f.category != "post-quantum":
            files.add(f.path)
    vulnerable = sum(n for c, n in by_cat.items() if c != "post-quantum")
    return {"vulnerable_findings": vulnerable, "files_with_vulnerable_crypto": len(files),
            "post_quantum_signals": by_cat.get("post-quantum", 0), "by_category": by_cat}


CONTACT = ("This scan is a starting point, not an assessment. A full post-quantum readiness "
           "assessment traces indirect uses (dependencies, KMS, wallets, vendors), measures "
           "on-chain key exposure and upgradeability, and produces a prioritised roadmap. "
           "Contact Deep Guard at security@deepguard.xyz.")


def to_markdown(findings: list[Finding], target: str) -> str:
    s = summarize(findings)
    lines = [
        "# pqscan report", "",
        f"Target: `{target}`  ", f"pqscan {VERSION}", "",
        "| Measure | Count |", "|---|--:|",
        f"| Quantum-vulnerable findings | {s['vulnerable_findings']} |",
        f"| Files with quantum-vulnerable cryptography | {s['files_with_vulnerable_crypto']} |",
        f"| Post-quantum signals | {s['post_quantum_signals']} |", "",
    ]
    if s["by_category"]:
        lines += ["## By category", "", "| Category | Findings |", "|---|--:|"]
        lines += [f"| {c} | {n} |" for c, n in sorted(s["by_category"].items())]
        lines.append("")
    if findings:
        lines += ["## Findings", "", "| Severity | Rule | File | Line | Match |", "|---|---|---|--:|---|"]
        for f in sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.path, f.line)):
            snippet = f.snippet.replace("|", "\\|").replace("`", "'")
            lines.append(f"| {f.severity} | {f.rule_id} {f.name} | `{f.path}` | {f.line} | `{snippet}` |")
        lines.append("")
        lines += ["## What each category means", ""]
        seen = set()
        for r in RULES:
            if r.category in s["by_category"] and r.category not in seen:
                seen.add(r.category)
                lines.append(f"- **{r.category}**: {r.advice}")
        lines.append("")
    lines += ["## Next steps", "", CONTACT, ""]
    return "\n".join(lines)


def to_sarif(findings: list[Finding]) -> dict:
    level = {"high": "error", "medium": "warning", "info": "note"}
    used = {f.rule_id for f in findings}
    rules = [{
        "id": r.id, "name": r.name.replace(" ", ""),
        "shortDescription": {"text": r.name},
        "fullDescription": {"text": r.advice},
        "help": {"text": r.advice + " " + CONTACT},
        "properties": {"category": r.category, "tags": ["post-quantum", r.category]},
        "defaultConfiguration": {"level": level[r.severity]},
    } for r in RULES if r.id in used]
    results = [{
        "ruleId": f.rule_id, "level": level[f.severity],
        "message": {"text": f"{f.name}: {f.snippet}"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": f.path},
            "region": {"startLine": f.line}}}],
    } for f in findings]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "pqscan", "version": VERSION,
                                      "informationUri": TOOL_URI, "rules": rules}},
                  "results": results}],
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Find quantum-vulnerable cryptography in a source tree.")
    p.add_argument("path", type=Path)
    p.add_argument("--format", choices=("markdown", "json", "sarif"), default="markdown")
    p.add_argument("--output", type=Path)
    p.add_argument("--fail-on", choices=("none", "info", "medium", "high"), default="none")
    args = p.parse_args(argv)

    if not args.path.exists():
        print(f"pqscan: no such path: {args.path}", file=sys.stderr)
        return 2
    findings = scan(args.path)
    if args.format == "markdown":
        out = to_markdown(findings, str(args.path))
    elif args.format == "json":
        out = json.dumps({"tool": "pqscan", "version": VERSION, "summary": summarize(findings),
                          "findings": [asdict(f) for f in findings]}, indent=2)
    else:
        out = json.dumps(to_sarif(findings), indent=2)
    if args.output:
        args.output.write_text(out + "\n")
    else:
        print(out)

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(f.category != "post-quantum" and SEVERITY_ORDER[f.severity] >= threshold
               for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
