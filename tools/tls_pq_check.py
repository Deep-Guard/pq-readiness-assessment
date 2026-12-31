#!/usr/bin/env python3
"""tls_pq_check: does a TLS endpoint negotiate hybrid post-quantum key exchange?

Connects with the local OpenSSL client, offering only the hybrid group(s) you name
(default X25519MLKEM768), and reports the TLS version and negotiated group. A server
that does not support any offered group fails the handshake, which is reported as "no".
A second handshake with classical groups confirms the host is reachable.

Requires OpenSSL 3.5 or later on PATH (ML-KEM hybrid groups). Only scan hosts you own or
are authorised to test.

Usage:
    python3 tools/tls_pq_check.py HOST[:PORT] [HOST[:PORT] ...] [--groups X25519MLKEM768]
                                  [--format markdown|json]
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys

HYBRID_DEFAULT = "X25519MLKEM768"
CLASSICAL = "X25519:secp256r1:secp384r1"


def openssl_version() -> tuple[int, int] | None:
    exe = shutil.which("openssl")
    if not exe:
        return None
    out = subprocess.run([exe, "version"], capture_output=True, text=True).stdout
    m = re.search(r"OpenSSL (\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else None


def handshake(host: str, port: int, groups: str, timeout: float) -> dict:
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host,
           "-groups", groups, "-tls1_3", "-brief"]
    try:
        proc = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout"}
    text = proc.stdout + proc.stderr
    version = re.search(r"Protocol version:\s*(\S+)", text)
    group = re.search(r"(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key|Negotiated group):\s*([^\s,]+)", text)
    sig = re.search(r"Signature type:\s*(\S+)", text)
    ok = version is not None
    return {"ok": ok, "protocol": version.group(1) if version else None,
            "group": group.group(1) if group else None,
            "cert_signature": sig.group(1) if sig else None,
            "error": None if ok else (text.strip().splitlines() or ["handshake failed"])[-1][:200]}


def check(target: str, groups: str, timeout: float) -> dict:
    host, _, port = target.partition(":")
    port_n = int(port) if port else 443
    pq = handshake(host, port_n, groups, timeout)
    classical = handshake(host, port_n, CLASSICAL, timeout)
    if pq["ok"]:
        verdict = "yes"
    elif classical["ok"]:
        verdict = "no"
    else:
        verdict = "unreachable"
    return {"target": f"{host}:{port_n}", "hybrid_pq": verdict, "offered_groups": groups,
            "pq_handshake": pq, "classical_handshake": classical}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Check TLS endpoints for hybrid post-quantum key exchange.")
    p.add_argument("targets", nargs="+")
    p.add_argument("--groups", default=HYBRID_DEFAULT)
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = p.parse_args(argv)

    v = openssl_version()
    if v is None or v < (3, 5):
        print("tls_pq_check: needs OpenSSL 3.5+ on PATH for ML-KEM hybrid groups "
              f"(found {'none' if v is None else '.'.join(map(str, v))})", file=sys.stderr)
        return 2
    results = [check(t, args.groups, args.timeout) for t in args.targets]
    if args.format == "json":
        print(json.dumps(results, indent=2))
    else:
        print("| Endpoint | Hybrid PQ key exchange | Negotiated group | TLS | Certificate signature |")
        print("|---|---|---|---|---|")
        for r in results:
            hs = r["pq_handshake"] if r["hybrid_pq"] == "yes" else r["classical_handshake"]
            print(f"| {r['target']} | {r['hybrid_pq']} | {hs.get('group') or '-'} | "
                  f"{hs.get('protocol') or '-'} | {hs.get('cert_signature') or '-'} |")
        print("\nOffered groups for the post-quantum check: " + args.groups)
        print("Hybrid key exchange protects session confidentiality against harvest-now, "
              "decrypt-later. Certificate signatures (authentication) remain classical until "
              "post-quantum certificates are deployed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
