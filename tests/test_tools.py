"""Unit tests for the self-assessment tools. Standard library only: python3 -m unittest."""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import inventory_score  # noqa: E402
import key_exposure  # noqa: E402
import pqscan  # noqa: E402

SAMPLE = ROOT / "tests" / "fixtures" / "sample_project"
INVENTORY_JSON = ROOT / "templates" / "crypto-inventory.example.json"


class PqscanTests(unittest.TestCase):
    def setUp(self):
        # Copy the sample project and add a fake key header at runtime, so no file that
        # looks like a private key is ever committed.
        self.tmp = Path(tempfile.mkdtemp())
        self.project = self.tmp / "project"
        shutil.copytree(SAMPLE, self.project)
        header = "-----BEGIN EC " + "PRIVATE KEY-----"
        (self.project / "deploy" / "test-only.key").write_text(f"{header}\nnot-a-key\n")
        self.findings = pqscan.scan(self.project)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def rule_ids(self):
        return {f.rule_id for f in self.findings}

    def test_detects_each_language(self):
        for rid in ("PQ001", "PQ020", "PQ021", "PQ031", "PQ040", "PQ041", "PQ061", "PQ070"):
            self.assertIn(rid, self.rule_ids(), rid)

    def test_records_post_quantum_signal(self):
        self.assertIn("PQ900", self.rule_ids())

    def test_never_prints_key_material(self):
        key = [f for f in self.findings if f.rule_id == "PQ070"]
        self.assertEqual(len(key), 1)
        self.assertNotIn("not-a-key", key[0].snippet)

    def test_skips_dependency_directories(self):
        nm = self.project / "node_modules" / "lib"
        nm.mkdir(parents=True)
        (nm / "x.ts").write_text('import { verifyMessage } from "ethers";\n')
        self.assertFalse(any("node_modules" in f.path for f in pqscan.scan(self.project)))

    def test_sarif_is_valid_shape(self):
        sarif = pqscan.to_sarif(self.findings)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(ids, self.rule_ids())
        for res in run["results"]:
            self.assertIn(res["level"], ("error", "warning", "note"))
            self.assertGreaterEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_fail_on_threshold(self):
        self.assertEqual(pqscan.main([str(self.project), "--format", "json",
                                      "--output", str(self.tmp / "o.json"), "--fail-on", "high"]), 1)
        clean = self.tmp / "clean"
        clean.mkdir()
        (clean / "a.ts").write_text('import { ml_kem768 } from "@noble/post-quantum/ml-kem";\n')
        self.assertEqual(pqscan.main([str(clean), "--output", str(self.tmp / "c.md"),
                                      "--fail-on", "info"]), 0)

    def test_markdown_points_to_professional_assessment(self):
        self.assertIn("security@deepguard.xyz", pqscan.to_markdown(self.findings, "x"))


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.inv = json.loads(INVENTORY_JSON.read_text())

    def test_example_validates(self):
        self.assertEqual(inventory_score.validate(self.inv), [])

    def test_example_priorities(self):
        result = inventory_score.score(self.inv)
        by_id = {i["id"]: i for i in result["items"]}
        self.assertEqual(by_id["C-001"]["priority"], "P1")
        self.assertEqual(by_id["K-001"]["priority"], "P1")
        self.assertEqual(by_id["S-001"]["priority"], "done")
        self.assertTrue(0 < result["readiness_score"] < 100)

    def test_pq_ready_asset_has_no_risk(self):
        a = {"id": "x", "name": "x", "category": "signature", "algorithm": "ML-DSA-65",
             "exposure": "harvestable", "replaceability": "pq-ready", "value": "critical"}
        self.assertEqual(inventory_score.score_asset(a)["risk"], 0)

    def test_lead_time_raises_risk(self):
        base = {"id": "x", "name": "x", "category": "signature", "algorithm": "ECDSA",
                "exposure": "onchain", "replaceability": "migration", "value": "high"}
        short = inventory_score.score_asset({**base, "lead_time_months": 3})["risk"]
        long_ = inventory_score.score_asset({**base, "lead_time_months": 36})["risk"]
        self.assertEqual(long_, 2 * short)

    def test_rejects_bad_values_and_duplicates(self):
        bad = {"assets": [
            {"id": "a", "name": "n", "category": "signature", "algorithm": "x",
             "exposure": "public", "replaceability": "config", "value": "high"},
            {"id": "a", "name": "n", "category": "signature", "algorithm": "x",
             "exposure": "none", "replaceability": "config", "value": "high"},
        ]}
        errors = inventory_score.validate(bad)
        self.assertTrue(any("exposure" in e for e in errors))
        self.assertTrue(any("duplicate" in e for e in errors))

    def test_min_score_exit_code(self):
        out = Path(tempfile.mkdtemp()) / "r.md"
        self.assertEqual(inventory_score.main([str(INVENTORY_JSON), "--output", str(out),
                                               "--min-score", "99"]), 1)
        self.assertEqual(inventory_score.main([str(INVENTORY_JSON), "--output", str(out),
                                               "--min-score", "10"]), 0)


class KeyExposureTests(unittest.TestCase):
    def test_bitcoin_address_types(self):
        self.assertEqual(key_exposure.btc_type("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"), "p2tr")
        self.assertEqual(key_exposure.btc_type("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"), "p2wpkh/p2wsh")
        self.assertEqual(key_exposure.btc_type("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), "p2pkh")
        self.assertEqual(key_exposure.btc_type("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"), "p2sh")


if __name__ == "__main__":
    unittest.main()
