import io
import json
import re
import unittest
import uuid
import zipfile
from pathlib import Path

from detectionhunter.engine import analyze
from detectionhunter.indicators import parse_indicators
from detectionhunter.ingest import parse_events
from detectionhunter.sigma import (
    MAX_SIGMA_RULES,
    sigma_rule_for_finding,
    sigma_rules,
    sigma_zip,
)

BASE = Path(__file__).resolve().parent.parent
DATE = "2026/01/15"


def parse_yaml_subset(text):
    """Parse the YAML subset sigma.py emits (maps, lists, quoted scalars).

    PyYAML is not a project dependency, so tests validate the document
    structure themselves; double-quoted scalars round-trip through JSON,
    which is exactly the escaping the emitter relies on.
    """
    lines = [line for line in text.splitlines() if line.strip()]
    pos = 0

    def scalar(raw):
        raw = raw.strip()
        if raw.startswith('"'):
            return json.loads(raw)
        if raw == "[]":
            return []
        if raw == "{}":
            return {}
        return int(raw)

    def parse(indent):
        nonlocal pos
        if lines[pos].lstrip().startswith("- "):
            items = []
            while pos < len(lines):
                line = lines[pos]
                current = len(line) - len(line.lstrip())
                if current != indent or not line.lstrip().startswith("- "):
                    break
                items.append(scalar(line.lstrip()[2:]))
                pos += 1
            return items
        mapping = {}
        while pos < len(lines):
            line = lines[pos]
            current = len(line) - len(line.lstrip())
            if current != indent:
                break
            key, _, rest = line.strip().partition(":")
            pos += 1
            if rest.strip():
                mapping[key] = scalar(rest)
            else:
                mapping[key] = parse(indent + 4)
        return mapping

    document = parse(0)
    assert pos == len(lines), "unparsed YAML lines remain"
    return document


class SigmaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        events = parse_events((BASE / "examples" / "demo.jsonl").read_bytes(), "demo.jsonl")
        indicators, _ = parse_indicators((BASE / "examples" / "indicators.txt").read_text())
        cls.findings = analyze(events, indicators)
        cls.rules = sigma_rules(cls.findings, rule_date=DATE)
        cls.by_id = {}
        for rule in cls.rules:
            cls.by_id.setdefault(rule.rule_id, []).append(rule)

    def document(self, rule):
        return parse_yaml_subset(rule.yaml_text)

    def test_demo_yields_one_draft_per_finding(self):
        self.assertEqual(len(self.findings), 12)
        self.assertEqual(len(self.rules), 12)
        self.assertEqual(len({rule.filename for rule in self.rules}), 12)
        for rule in self.rules:
            self.assertTrue(rule.filename.endswith(".yml"))

    def test_required_fields_and_valid_values(self):
        for rule in self.rules:
            doc = self.document(rule)
            for field in ("title", "id", "status", "description", "references",
                          "author", "date", "logsource", "detection", "level"):
                self.assertIn(field, doc, (rule.filename, field))
            uuid.UUID(doc["id"])  # raises unless a real UUID
            self.assertEqual(doc["status"], "experimental")
            self.assertEqual(doc["author"], "DetectionHunter")
            self.assertRegex(doc["date"], r"^\d{4}-\d{2}-\d{2}$")
            self.assertEqual(doc["logsource"]["product"], "windows")
            self.assertIn(doc["logsource"].get("service"), {"sysmon", "security", "system"})
            self.assertIn(doc["level"], {"informational", "low", "medium", "high", "critical"})
            self.assertEqual(doc["detection"]["condition"], "selection")
            self.assertTrue(doc["detection"]["selection"])
            self.assertTrue(doc["references"])
            self.assertIn("Review", doc["description"])
            self.assertIn("does not confirm", doc["description"])

    def test_attack_tags_and_references(self):
        doc = self.document(self.by_id["DH-001"][0])
        self.assertEqual(doc["tags"], ["attack.t1059.001"])
        self.assertIn("https://attack.mitre.org/techniques/T1059/001/", doc["references"])
        doc = self.document(self.by_id["DH-009"][0])
        self.assertEqual(doc["tags"], ["attack.t1003.001"])
        for rule in self.by_id["IOC"]:
            self.assertNotIn("tags", self.document(rule))

    def test_selections_are_anchored_to_observed_values(self):
        selection = self.document(self.by_id["DH-001"][0])["detection"]["selection"]
        self.assertEqual(selection["EventID"], 1)
        self.assertEqual(selection["Image|endswith"], "\\powershell.exe")
        self.assertEqual(selection["CommandLine|contains"], "-EncodedCommand")
        # The encoded payload itself is never copied into the rule.
        self.assertNotIn("VwByAGkAdABl", self.by_id["DH-001"][0].yaml_text)

        selection = self.document(self.by_id["DH-003"][0])["detection"]["selection"]
        self.assertEqual(selection["ParentImage|endswith"], "\\winword.exe")
        self.assertEqual(selection["Image|endswith"], "\\powershell.exe")

        selection = self.document(self.by_id["DH-009"][0])["detection"]["selection"]
        self.assertEqual(selection["TargetImage|endswith"], "\\lsass.exe")
        self.assertEqual(selection["GrantedAccess"], "0x1010")

        selection = self.document(self.by_id["DH-008"][0])["detection"]["selection"]
        self.assertEqual(selection, {"EventID": 1102})

    def test_ioc_selections_exact_or_contains(self):
        selections = [self.document(rule)["detection"]["selection"] for rule in self.by_id["IOC"]]
        self.assertIn({"EventID": 22, "QueryName": ["example.test", "example.test."]}, selections)
        self.assertIn({"EventID": 3, "DestinationIp": "203.0.113.42"}, selections)
        self.assertTrue(any(item.get("Hashes|contains") == "a" * 64 for item in selections))

    def test_level_follows_severity_with_task_name_downgrade(self):
        self.assertEqual(self.by_id["DH-002"][0].level, "high")
        self.assertEqual(self.by_id["DH-001"][0].level, "medium")
        # DH-006 is anchored to the observed task name only.
        self.assertEqual(self.by_id["DH-006"][0].level, "low")
        doc = self.document(self.by_id["DH-006"][0])
        self.assertEqual(doc["detection"]["selection"]["TaskName"], "\\DemoTask")
        self.assertIn("not retained", doc["description"])

    def test_no_hostname_or_source_file_leaks(self):
        for rule in self.rules:
            self.assertNotIn("DEMO-PC", rule.yaml_text)
            self.assertNotIn("demo.jsonl", rule.yaml_text)

    def test_deterministic_ids_and_dedup(self):
        again = sigma_rules(self.findings, rule_date=DATE)
        self.assertEqual([rule.yaml_text for rule in again],
                         [rule.yaml_text for rule in self.rules])
        doubled = sigma_rules(self.findings + self.findings, rule_date=DATE)
        self.assertEqual(len(doubled), len(self.rules))

    def test_distinct_observed_combinations_stay_separate(self):
        base = next(item for item in self.findings if item["rule_id"] == "DH-003")
        other = json.loads(json.dumps(base))
        other["evidence"]["event"]["image"] = "C:\\Windows\\System32\\cmd.exe"
        self.assertEqual(len(sigma_rules([base, other], rule_date=DATE)), 2)

    def test_escaping_round_trips(self):
        nasty = 'evil"test\\path: value\nsecond line\ttab'
        finding = {
            "kind": "ioc_match", "rule_id": "IOC", "severity": "medium",
            "event_id": 1, "entity_values": [nasty],
            "evidence": {"matched_field": "command_line",
                         "event": {"event_id": 1, "provider": "Microsoft-Windows-Sysmon"}},
        }
        rule = sigma_rule_for_finding(finding, rule_date=DATE)
        doc = self.document(rule)
        self.assertEqual(doc["detection"]["selection"]["CommandLine|contains"], nasty)
        # The embedded newline must not inject extra YAML lines/keys.
        self.assertNotIn("\nsecond line", rule.yaml_text)
        self.assertEqual(set(doc), {"title", "id", "status", "description", "references",
                                     "author", "date", "logsource", "detection",
                                     "falsepositives", "level"})

    def test_unsupported_findings_produce_no_rule(self):
        for finding in (
            {"kind": "osint", "rule_id": "OSINT", "severity": "info"},
            {"kind": "hypothesis", "rule_id": "DH-999", "severity": "high"},
            {"kind": "ioc_match", "rule_id": "IOC", "entity_values": [],
             "evidence": {"matched_field": "query_name", "event": {}}},
            {"kind": "hypothesis", "rule_id": "DH-001", "severity": "medium",
             "evidence": {"event": {"event_id": 1}}},
            "not-a-dict",
            None,
        ):
            self.assertIsNone(sigma_rule_for_finding(finding, rule_date=DATE), finding)
        self.assertEqual(sigma_rules([], rule_date=DATE), [])

    def test_zip_package(self):
        data = sigma_zip(self.findings, rule_date=DATE)
        self.assertEqual(data, sigma_zip(self.findings, rule_date=DATE))
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            self.assertEqual(len(names), len(self.rules) + 1)
            self.assertIn("README.txt", names)
            self.assertEqual(len(set(names)), len(names))
            for name in names:
                if name.endswith(".yml"):
                    doc = parse_yaml_subset(archive.read(name).decode("utf-8"))
                    self.assertEqual(doc["status"], "experimental")
            self.assertIn("Review", archive.read("README.txt").decode("utf-8"))

    def test_rule_cap(self):
        findings = [{
            "kind": "ioc_match", "rule_id": "IOC", "severity": "medium",
            "event_id": 22, "entity_values": [f"host{index}.example.test"],
            "evidence": {"matched_field": "query_name",
                         "event": {"event_id": 22, "provider": "Microsoft-Windows-Sysmon"}},
        } for index in range(MAX_SIGMA_RULES + 5)]
        self.assertEqual(len(sigma_rules(findings, rule_date=DATE)), MAX_SIGMA_RULES)


if __name__ == "__main__":
    unittest.main()
