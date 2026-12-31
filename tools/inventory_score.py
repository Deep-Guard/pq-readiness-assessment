#!/usr/bin/env python3
"""inventory_score: validate a cryptographic inventory and compute readiness scores.

Implements the scoring model in methodology/05-scoring.md. Input is an inventory file
that follows templates/crypto-inventory.yml (YAML, if PyYAML is installed) or the same
structure as JSON.

Usage:
    python3 tools/inventory_score.py INVENTORY [--format markdown|json] [--output FILE]
                                               [--min-score N]

Exit codes: 0 ok, 1 score below --min-score, 2 invalid inventory.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

VERSION = "0.1.0"

EXPOSURE = {  # How much of the key or data an adversary can already collect.
    "none": 0,            # never used, or only a hash of the public key is known
    "offchain": 1,        # public key shared with counterparties or services only
    "onchain": 2,         # public key on a public ledger or in public certificates
    "harvestable": 3,     # on-chain or in transit, protecting long-lived secrets or value
}
REPLACEABILITY = {  # How hard it is to move this asset to a post-quantum scheme.
    "pq-ready": 0,        # post-quantum or hybrid already deployed
    "config": 1,          # change of configuration, library or key rotation
    "migration": 2,       # contract migration, funds movement or coordinated client upgrade
    "immutable": 3,       # immutable contract, hard fork or third party you do not control
}
VALUE_TIERS = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CATEGORIES = {"signature", "key-exchange", "encryption", "hash", "other"}
REQUIRED = ("id", "name", "category", "algorithm", "exposure", "replaceability", "value")

MAX_ITEM_RISK = VALUE_TIERS["critical"] * (max(EXPOSURE.values()) + max(REPLACEABILITY.values())) * 2


def load(path: Path) -> dict:
    text = path.read_text()
    if path.suffix in (".yml", ".yaml"):
        try:
            import yaml  # type: ignore
        except ImportError:
            raise SystemExit("inventory_score: YAML input needs PyYAML (pip install pyyaml), or pass JSON")
        return yaml.safe_load(text)
    return json.loads(text)


def validate(inv: dict) -> list[str]:
    errors = []
    if not isinstance(inv, dict) or not isinstance(inv.get("assets"), list):
        return ["inventory must be a mapping with an 'assets' list"]
    seen = set()
    for i, a in enumerate(inv["assets"]):
        where = f"assets[{i}]"
        if not isinstance(a, dict):
            errors.append(f"{where}: must be a mapping")
            continue
        for k in REQUIRED:
            if k not in a:
                errors.append(f"{where}: missing '{k}'")
        if a.get("id") in seen:
            errors.append(f"{where}: duplicate id '{a.get('id')}'")
        seen.add(a.get("id"))
        for field, allowed in (("exposure", EXPOSURE), ("replaceability", REPLACEABILITY),
                               ("value", VALUE_TIERS), ("category", CATEGORIES)):
            if field in a and a[field] not in allowed:
                errors.append(f"{where}: {field} '{a[field]}' not one of {sorted(allowed)}")
        lt = a.get("lead_time_months", 6)
        if not isinstance(lt, (int, float)) or lt < 0:
            errors.append(f"{where}: lead_time_months must be a non-negative number")
    return errors


def lead_factor(months: float) -> float:
    """1.0 up to 6 months, rising linearly to 2.0 at 36 months and beyond."""
    if months <= 6:
        return 1.0
    return min(2.0, 1.0 + (months - 6) / 30)


def score_asset(a: dict) -> dict:
    e = EXPOSURE[a["exposure"]]
    r = REPLACEABILITY[a["replaceability"]]
    v = VALUE_TIERS[a["value"]]
    lf = lead_factor(float(a.get("lead_time_months", 6)))
    risk = 0.0 if r == 0 else v * (e + r) * lf
    if risk == 0:
        priority = "done"
    elif risk >= 20:
        priority = "P1"
    elif risk >= 10:
        priority = "P2"
    elif risk >= 5:
        priority = "P3"
    else:
        priority = "P4"
    return {"id": a["id"], "name": a["name"], "algorithm": a["algorithm"], "category": a["category"],
            "risk": round(risk, 1), "priority": priority, "owner": a.get("owner", ""),
            "notes": a.get("notes", "")}


def score(inv: dict) -> dict:
    items = [score_asset(a) for a in inv["assets"]]
    total = sum(i["risk"] for i in items)
    worst = MAX_ITEM_RISK * max(1, len(items))
    readiness = round(100 * (1 - total / worst), 1) if items else 100.0
    counts = {p: sum(1 for i in items if i["priority"] == p) for p in ("P1", "P2", "P3", "P4", "done")}
    return {"organisation": inv.get("organisation", ""), "assessed": inv.get("assessed", ""),
            "readiness_score": readiness, "priorities": counts,
            "items": sorted(items, key=lambda i: -i["risk"])}


def to_markdown(result: dict) -> str:
    org = result["organisation"] or "Unnamed organisation"
    lines = [f"# Post-quantum readiness: {org}", ""]
    if result["assessed"]:
        lines += [f"Inventory date: {result['assessed']}", ""]
    lines += [
        f"**Readiness score: {result['readiness_score']} / 100** (inventory_score {VERSION}, "
        "model in methodology/05-scoring.md)", "",
        "| Priority | Assets |", "|---|--:|",
    ]
    lines += [f"| {p} | {n} |" for p, n in result["priorities"].items()]
    lines += ["", "| Priority | Risk | Asset | Algorithm | Category | Owner |", "|---|--:|---|---|---|---|"]
    for i in result["items"]:
        lines.append(f"| {i['priority']} | {i['risk']} | {i['id']}: {i['name']} | {i['algorithm']} | "
                     f"{i['category']} | {i['owner']} |")
    lines += [
        "", "## Reading this report", "",
        "- **P1**: start now; the asset is valuable, exposed and slow to replace.",
        "- **P2**: schedule within the current planning cycle.",
        "- **P3 / P4**: track; fold into routine upgrades.",
        "- The score reflects only the assets listed. An incomplete inventory overstates readiness.", "",
        "A self-assessment is a starting point. For an independent assessment with on-chain "
        "exposure analysis, verifier conformance testing and a migration roadmap, contact "
        "Deep Guard at security@deepguard.xyz.", "",
    ]
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Score a post-quantum cryptographic inventory.")
    p.add_argument("inventory", type=Path)
    p.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p.add_argument("--output", type=Path)
    p.add_argument("--min-score", type=float)
    args = p.parse_args(argv)

    inv = load(args.inventory)
    errors = validate(inv)
    if errors:
        for e in errors:
            print(f"inventory_score: {e}", file=sys.stderr)
        return 2
    result = score(inv)
    out = to_markdown(result) if args.format == "markdown" else json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(out + "\n")
    else:
        print(out)
    if args.min_score is not None and result["readiness_score"] < args.min_score:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
