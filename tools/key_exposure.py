#!/usr/bin/env python3
"""key_exposure: has an address already revealed its public key on-chain?

An address that has never signed a transaction reveals only a hash of its public key.
Once it signs, the full public key is public forever, and a future quantum computer
could derive the private key from it. This tool checks a list of addresses:

- EVM chains: an account whose nonce is above zero has sent a transaction, so its
  public key can be recovered from that signature (eth_getTransactionCount over JSON-RPC).
- Bitcoin: an address that has spent an output has revealed its public key in the
  spending input (mempool.space-compatible Esplora API). P2PK and Taproot key-path
  outputs reveal the key even before spending; the tool reports the address type.

Network access goes only to the RPC or API URL you pass. Smart-contract wallets (for
example Safe, Starknet or ERC-4337 accounts) are reported separately: their exposure is
that of their signer keys, which must be checked too.

Usage:
    python3 tools/key_exposure.py evm --rpc URL ADDRESS [ADDRESS ...]
    python3 tools/key_exposure.py btc [--api https://mempool.space/api] ADDRESS [ADDRESS ...]
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request

UA = {"User-Agent": "pq-readiness-assessment/0.1 (+https://github.com/Deep-Guard/pq-readiness-assessment)",
      "Content-Type": "application/json"}


def rpc(url: str, method: str, params: list) -> object:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers=UA)
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.load(resp)
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]


def evm(url: str, addresses: list[str]) -> list[dict]:
    out = []
    for a in addresses:
        nonce = int(rpc(url, "eth_getTransactionCount", [a, "latest"]), 16)
        code = rpc(url, "eth_getCode", [a, "latest"])
        is_contract = code not in ("0x", "0x0", None)
        if is_contract:
            status = "contract: check its signer keys"
        elif nonce > 0:
            status = "exposed"
        else:
            status = "not exposed (hash only)"
        out.append({"address": a, "nonce": nonce, "contract": is_contract, "status": status})
    return out


def btc_type(addr: str) -> str:
    a = addr.lower()
    if a.startswith(("bc1p", "tb1p")):
        return "p2tr"
    if a.startswith(("bc1q", "tb1q")):
        return "p2wpkh/p2wsh"
    if addr.startswith(("3", "2")):
        return "p2sh"
    if addr.startswith(("1", "m", "n")):
        return "p2pkh"
    return "unknown"


def btc(api: str, addresses: list[str]) -> list[dict]:
    out = []
    for a in addresses:
        req = urllib.request.Request(f"{api.rstrip('/')}/address/{a}", headers=UA)
        with urllib.request.urlopen(req, timeout=20) as resp:
            info = json.load(resp)
        spent = info["chain_stats"]["spent_txo_count"] + info["mempool_stats"]["spent_txo_count"]
        funded = info["chain_stats"]["funded_txo_sum"] - info["chain_stats"]["spent_txo_sum"]
        kind = btc_type(a)
        if kind == "p2tr":
            status = "exposed (taproot output key is public)"
        elif spent > 0:
            status = "exposed (has spent)"
        else:
            status = "not exposed (hash only)"
        out.append({"address": a, "type": kind, "spent_outputs": spent,
                    "balance_sats": funded, "status": status})
    return out


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Check whether addresses have exposed their public keys.")
    sub = p.add_subparsers(dest="chain", required=True)
    pe = sub.add_parser("evm")
    pe.add_argument("--rpc", required=True)
    pe.add_argument("addresses", nargs="+")
    pb = sub.add_parser("btc")
    pb.add_argument("--api", default="https://mempool.space/api")
    pb.add_argument("addresses", nargs="+")
    p.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = p.parse_args(argv)

    rows = evm(args.rpc, args.addresses) if args.chain == "evm" else btc(args.api, args.addresses)
    if args.format == "json":
        print(json.dumps(rows, indent=2))
        return 0
    cols = list(rows[0].keys()) if rows else ["address", "status"]
    print("| " + " | ".join(cols) + " |")
    print("|" + "---|" * len(cols))
    for r in rows:
        print("| " + " | ".join(str(r[c]) for c in cols) + " |")
    print("\nMove value away from exposed addresses to fresh ones as an interim measure; "
          "plan post-quantum signing for the long term.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
