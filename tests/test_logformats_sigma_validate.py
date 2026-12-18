"""New log formats and Sigma validation/example-testing/coverage.

All fixtures are synthetic and local; no network is used.
"""
import unittest
from pathlib import Path

from detectionhunter.engine import analyze
from detectionhunter.indicators import parse_indicators
from detectionhunter.ingest import LogFormatError, parse_events, parse_events_with_warnings
from detectionhunter.sigma import sigma_rules
from detectionhunter.sigma_validate import (
    attack_coverage,
    match_sigma_document,
    parse_sigma_yaml,
    test_sigma_rules,
    validate_sigma_document,
    validate_sigma_rule,
)

BASE = Path(__file__).resolve().parent.parent
EXAMPLES = BASE / "examples"


def load(name):
    return parse_events_with_warnings((EXAMPLES / name).read_bytes(), name)


class LogFormatTests(unittest.TestCase):
    def test_sysmon_wef_xml(self):
        result = load("sysmon-wef.xml")
        self.assertEqual(len(result.events), 2)
        dns, process = result.events
        self.assertEqual(dns["event_id"], 22)
        self.assertEqual(dns["provider"], "Microsoft-Windows-Sysmon")
        self.assertEqual(dns["query_name"], "example.test")
        self.assertEqual(dns["log_format"], "windows_xml")
        findings = analyze(result.events, parse_indicators("example.test")[0])
        self.assertEqual({item["rule_id"] for item in findings},
                         {"IOC", "DH-001", "DH-003"})
        self.assertEqual(process["computer"], "DEMO-PC")

    def test_xml_rejects_dtd_and_non_event(self):
        with self.assertRaises(LogFormatError):
            parse_events(b'<!DOCTYPE x [<!ENTITY e "boom">]><Event/>', "x.xml")
        with self.assertRaises(LogFormatError):
            parse_events(b"<html><body>no</body></html>", "x.xml")

    def test_cef(self):
        result = load("network.cef")
        self.assertEqual(len(result.events), 2)
        first = result.events[0]
        self.assertEqual(first["log_format"], "cef")
        self.assertEqual(first["destination_ip"], "203.0.113.42")
        self.assertEqual(first["destination_hostname"], "example.test")
        self.assertEqual(first["signature"], "Blocked DNS query")
        self.assertTrue(first["timestamp"].startswith("2026-01-15T10:00:00"))
        indicators, _ = parse_indicators("example.test\n203.0.113.42")
        findings = analyze(result.events, indicators)
        self.assertTrue(findings)
        self.assertTrue(all(item["rule_id"] == "IOC" for item in findings))

    def test_cef_escapes_and_skipped_lines(self):
        raw = (b"not a cef line\n"
               b"CEF:0|Demo|FW|1|1|Pipe \\| in name|5|src=10.0.0.1 dst=203.0.113.42 msg=a\\=b c\n")
        result = parse_events_with_warnings(raw, "fw.cef")
        self.assertEqual(len(result.events), 1)
        self.assertEqual(result.events[0]["signature"], "Pipe | in name")
        self.assertEqual(result.events[0]["message"], "a=b c")
        self.assertTrue(any("CEF" in warning for warning in result.warnings))

    def test_leef_1_and_2(self):
        result = load("network.leef")
        self.assertEqual(len(result.events), 2)
        self.assertEqual(result.events[0]["destination_hostname"], "example.test")
        self.assertEqual(result.events[0]["url"], "https://example.test/path")
        self.assertEqual(result.events[1]["destination_ip"], "198.51.100.7")
        self.assertTrue(all(event["log_format"] == "leef" for event in result.events))

    def test_zeek_tsv_and_json(self):
        result = load("zeek-dns.log")
        self.assertEqual(len(result.events), 2)
        self.assertEqual(result.events[0]["query_name"], "example.test")
        self.assertEqual(result.events[0]["source_ip"], "10.0.0.5")
        self.assertEqual(result.events[0]["log_format"], "zeek")
        raw = (b'{"_path":"dns","ts":1768471200.0,"id.orig_h":"10.0.0.5",'
               b'"id.resp_h":"8.8.8.8","query":"example.test"}\n')
        result = parse_events_with_warnings(raw, "dns.jsonl")
        self.assertEqual(result.events[0]["query_name"], "example.test")
        self.assertTrue(any("Zeek" in warning for warning in result.warnings))

    def test_suricata_eve(self):
        result = load("suricata-eve.jsonl")
        self.assertEqual(len(result.events), 3)
        alert, dns, http = result.events
        self.assertEqual(alert["signature"], "ET DEMO synthetic alert")
        self.assertEqual(alert["destination_ip"], "203.0.113.42")
        self.assertEqual(dns["query_name"], "example.test")
        self.assertEqual(http["destination_hostname"], "www.microsoft.com")
        self.assertTrue(any("Suricata" in warning for warning in result.warnings))
        indicators, _ = parse_indicators("example.test\n203.0.113.42")
        findings = analyze(result.events, indicators)
        self.assertTrue(all(item["rule_id"] == "IOC" for item in findings))

    def test_wef_winlogbeat_json(self):
        raw = (b'{"@timestamp":"2026-01-15T10:04:00Z","winlog":{"event_id":22,'
               b'"provider_name":"Microsoft-Windows-Sysmon",'
               b'"channel":"Microsoft-Windows-Sysmon/Operational",'
               b'"computer_name":"DEMO-PC","event_data":{"Image":"C:\\\\Demo\\\\browser.exe",'
               b'"QueryName":"example.test"}}}\n')
        result = parse_events_with_warnings(raw, "wef.jsonl")
        event = result.events[0]
        self.assertEqual(event["event_id"], 22)
        self.assertEqual(event["query_name"], "example.test")
        self.assertEqual(event["log_format"], "wef_json")

    def test_auth_log_still_routes_to_auth_parser(self):
        result = load("linux-auth.log")
        self.assertTrue(result.events)
        self.assertTrue(all(event.get("auth_program") for event in result.events))


class SigmaValidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = parse_events((EXAMPLES / "demo.jsonl").read_bytes(), "demo.jsonl")
        indicators, _ = parse_indicators((EXAMPLES / "indicators.txt").read_text())
        cls.rules = sigma_rules(analyze(cls.events, indicators), rule_date="2026-01-15")

    def test_all_demo_drafts_valid_and_match_example_events(self):
        report = test_sigma_rules(self.rules, self.events)
        self.assertEqual(len(report), 12)
        for row in report:
            self.assertTrue(row["valid"], row)
            self.assertEqual(row["status"], "matched", row)
            self.assertTrue(row["matched_events"], row)

    def test_schema_errors_are_reported(self):
        document = parse_sigma_yaml(self.rules[0].yaml_text)
        broken = dict(document)
        del broken["title"]
        broken["level"] = "severe"
        broken["status"] = "production"
        broken["id"] = "not-a-uuid"
        broken["detection"] = {"selection": {"Image|frobnicate": "x"},
                               "condition": "missing_selection"}
        result = validate_sigma_document(broken)
        self.assertFalse(result["valid"])
        joined = " ".join(result["errors"])
        for fragment in ("title", "level", "status", "UUID", "frobnicate",
                         "missing_selection"):
            self.assertIn(fragment, joined)

    def test_legacy_date_warns_and_unknown_top_level_warns(self):
        document = parse_sigma_yaml(self.rules[0].yaml_text)
        document["date"] = "2026/01/15"
        document["custom_field"] = "x"
        result = validate_sigma_document(document)
        self.assertTrue(result["valid"])
        self.assertTrue(any("YYYY/MM/DD" in warning for warning in result["warnings"]))
        self.assertTrue(any("custom_field" in warning for warning in result["warnings"]))

    def test_unparseable_yaml_is_invalid_not_exception(self):
        result = validate_sigma_rule("title: [unclosed\n\tbad: tab")
        self.assertFalse(result["valid"])

    def test_condition_logic_and_modifiers(self):
        document = {
            "title": "t", "logsource": {"product": "windows"},
            "detection": {
                "selection_img": {"Image|endswith": "\\powershell.exe"},
                "selection_cmd": {"CommandLine|contains|all": ["-enc", "demo"]},
                "filter": {"Computer": "DEMO-PC"},
                "condition": "1 of selection_* and not filter",
            },
            "level": "medium",
        }
        event = {"image": "C:\\Windows\\powershell.exe",
                 "command_line": "powershell -enc demo", "computer": "OTHER-PC"}
        self.assertTrue(match_sigma_document(document, event))
        event["computer"] = "DEMO-PC"
        self.assertFalse(match_sigma_document(document, event))
        # Field not retained -> not evaluable, never guessed.
        self.assertIsNone(match_sigma_document(document, {"computer": "OTHER-PC"}))

    def test_dh011_draft_not_evaluable_without_message(self):
        events = parse_events((EXAMPLES / "linux-auth.log").read_bytes(), "linux-auth.log")
        rules = sigma_rules(analyze(events, []), rule_date="2026-01-15")
        self.assertTrue(rules)
        report = test_sigma_rules(rules, events)
        for row in report:
            self.assertTrue(row["valid"], row)
            self.assertEqual(row["status"], "not_evaluable", row)

    def test_attack_coverage(self):
        coverage = attack_coverage(self.rules)
        self.assertEqual(coverage["catalogue_total"], 10)
        self.assertEqual(coverage["missing_catalogue"], ["T1110"])
        self.assertEqual(coverage["percent"], 90)
        self.assertEqual(coverage["untagged_rules"], 3)
        techniques = {item["technique"] for item in coverage["techniques"]}
        self.assertIn("T1059.001", techniques)
        self.assertIn("T1003.001", techniques)


if __name__ == "__main__":
    unittest.main()
