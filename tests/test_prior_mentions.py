"""«Ya visto en la suite» panel tests: synthetic local index, no network."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detectionhunter.indicators import Indicator
from detectionhunter.prior_mentions import (
    MAX_ENTITIES,
    collect_prior_mentions,
    run_entities,
    run_exclude,
)
from hunter_bridge import index_bundle
from hunter_common import make_bundle

HASH = "b" * 64
FINDINGS = [
    {"id": "dh-own1", "entity_values": ["evil.example.com", "192.0.2.10"]},
    {"id": "dh-own2", "entity_values": ["CVE-2026-12345", "WS-FIXTURE-01",
                                        "C:\\Users\\fixture\\run.ps1", HASH]},
]
INDICATORS = [Indicator("domain", "evil.example.com"),
              Indicator("domain", "unmatched.example.net")]


def seed(producer, finding_id, title, summary="", entity_values=(),
         case_id="", case_label=""):
    bundle = make_bundle(producer, [{
        "id": finding_id, "title": title, "summary": summary,
        "source": "Fixture", "entity_values": list(entity_values),
        "observed_at": "2026-12-01T00:00:00Z",
    }])
    index_bundle(bundle, case_id=case_id, case_label=case_label)


class PriorMentionsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="dh-xref-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": directory.name})
        env.start()
        self.addCleanup(env.stop)

    def test_run_entities_finding_first_no_host_or_path(self):
        self.assertEqual(run_entities(FINDINGS, INDICATORS), [
            "evil.example.com", "192.0.2.10", "CVE-2026-12345", HASH,
            "unmatched.example.net"])

    def test_entity_match_vs_text_mention_and_own_run_excluded(self):
        seed("DetectionHunter", "dh-own1", "Own finding",
             entity_values=["evil.example.com"])
        seed("WatchHunter", "w1", "Domain watch",
             entity_values=["evil.example.com"],
             case_id="case-1", case_label="Caso fixture")
        seed("CaseHunter", "c1", "Note",
             summary="Analyst saw 192.0.2.10 and CVE-2026-12345 in a report")
        seed("ReverseHunter", "r1", "Sample", entity_values=[HASH])
        collected = dict(collect_prior_mentions(
            run_entities(FINDINGS, INDICATORS), exclude=run_exclude(FINDINGS)))
        self.assertEqual(
            [(row["producer"], row["match"], row["case_label"])
             for row in collected["evil.example.com"]],
            [("WatchHunter", "entity", "Caso fixture")])
        self.assertEqual(collected["192.0.2.10"][0]["match"], "mention")
        self.assertEqual(collected["CVE-2026-12345"][0]["producer"],
                         "CaseHunter")
        self.assertEqual(collected[HASH][0]["match"], "entity")
        self.assertEqual(collected["unmatched.example.net"], [])

    def test_entities_capped(self):
        many = [f"host{i}.example.com" for i in range(MAX_ENTITIES + 5)]
        self.assertEqual(len(collect_prior_mentions(many)), MAX_ENTITIES)

    def test_absent_index_is_empty_and_not_created(self):
        missing = self.directory / "not-created"
        with patch.dict(os.environ, {"HUNTER_SUITE_DIR": str(missing)}):
            collected = collect_prior_mentions(
                run_entities(FINDINGS, INDICATORS))
        self.assertTrue(all(mentions == [] for _e, mentions in collected))
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
