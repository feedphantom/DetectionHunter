import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detectionhunter.engine import analyze, bundle_bytes, export_timestamp, findings_csv, results_bundle
from detectionhunter.history import clear_history, get_run, list_runs, save_run
from detectionhunter.indicators import (
    Indicator,
    extract_candidates,
    indicators_from_bundle,
    match_indicators,
    normalize_indicator,
    parse_indicators,
)
from detectionhunter.ingest import LogFormatError, normalize_event, parse_events
from detectionhunter.privacy import evidence_event
from detectionhunter.rules import EVENT_RULES, RULE_BY_ID
from hunter_common import load_bundle, make_bundle

BASE = Path(__file__).resolve().parent.parent


class ParsingTests(unittest.TestCase):
    def test_nested_xml_json(self):
        event = parse_events((BASE / "examples" / "nested-event.json").read_bytes(), "nested.json")[0]
        self.assertEqual(event["event_id"], 22)
        self.assertEqual(event["provider"], "Microsoft-Windows-Sysmon")
        self.assertEqual(event["query_name"], "example.test")
        self.assertEqual(event["timestamp"], "2026-01-15T10:04:00Z")

    def test_powershell_eventdata_dictionary(self):
        event = normalize_event({"System": {"EventID": 1, "Computer": "PC", "TimeCreated": {"SystemTime": "2026-01-01T00:00:00Z"}}, "EventData": {"Image": "powershell.exe", "CommandLine": "powershell.exe -enc QUFBQUFBQUFBQUFBQUFBQUFB"}})
        self.assertEqual(event["image"], "powershell.exe")
        self.assertTrue(RULE_BY_ID["DH-001"].check(event))

    def test_ecs_fields(self):
        event = normalize_event({"winlog": {"event_id": "22", "provider_name": "Microsoft-Windows-Sysmon"}, "dns": {"question": {"name": "example.test"}}, "host": {"name": "PC"}, "@timestamp": "2026-01-01T00:00:00Z"})
        self.assertEqual(event["event_id"], 22)
        self.assertEqual(event["query_name"], "example.test")
        self.assertEqual(event["computer"], "PC")

    def test_csv_semicolon_and_bom(self):
        event = parse_events("\ufeffEventID;Image;CommandLine\n1;powershell.exe;hello\n".encode(), "a.csv")[0]
        self.assertEqual(event["event_id"], 1)
        self.assertEqual(event["command_line"], "hello")

    def test_csv_quoted_comma(self):
        event = parse_events(b'EventID,CommandLine\n1,"one,two"\n', "a.csv")[0]
        self.assertEqual(event["command_line"], "one,two")

    def test_utf16(self):
        self.assertEqual(parse_events('[{"EventID":22}]'.encode("utf-16"), "a.json")[0]["event_id"], 22)

    def test_jsonl_line_numbers(self):
        with self.assertRaisesRegex(LogFormatError, "2"):
            parse_events(b'{"EventID":1}\n{broken}\n', "a.jsonl")

    def test_wrapped_array(self):
        self.assertEqual(len(parse_events(b'{"events":[{"EventID":1}]}', "a.json")), 1)

    def test_invalid_inputs(self):
        for content, name in [(b"", "a.csv"), (b"[]", "a.json"), (b"[1]", "a.json"), (b"{}", "a.evtx"), (b"\xff", "a.json"), (b"{", "a.json"), (b"a,a\nx,y\n", "a.csv"), (b"a,b\nx,y,z\n", "a.csv")]:
            with self.subTest(content=content), self.assertRaises(LogFormatError):
                parse_events(content, name)

    def test_limits(self):
        with self.assertRaises(LogFormatError):
            parse_events(b"{}", "a.json", max_bytes=1)
        with self.assertRaises(LogFormatError):
            parse_events(b"[{},{}]", "a.json", max_rows=1)
        deep = {"a": 1}
        for _ in range(20):
            deep = {"a": deep}
        with self.assertRaises(LogFormatError):
            normalize_event(deep)
        with self.assertRaises(LogFormatError):
            normalize_event({"CommandLine": "A" * 32_769})


class IndicatorTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(normalize_indicator("HTTPS://EXAMPLE.COM./path"), Indicator("domain", "example.com"))
        self.assertEqual(normalize_indicator("example[.]com"), Indicator("domain", "example.com"))
        self.assertEqual(normalize_indicator("2001:0DB8:0:0::1"), Indicator("ip", "2001:db8::1"))
        self.assertEqual(normalize_indicator("bücher.example"), Indicator("domain", "xn--bcher-kva.example"))
        self.assertEqual(normalize_indicator("A" * 64), Indicator("hash", "a" * 64))
        self.assertIsNone(normalize_indicator("999.10.0.1"))
        self.assertIsNone(normalize_indicator("invalid_domain.example"))
        self.assertIsNone(normalize_indicator("fe80::1%12"))
        self.assertIsNone(normalize_indicator("example.com", "ip"))

    def test_extract_from_prose(self):
        items, rejected = parse_indicators("# comment\nContact hxxps://EXAMPLE[.]TEST/path and 203.0.113.42\nSHA256=" + "A" * 64 + "\nnot-an-indicator")
        self.assertEqual({item.kind for item in items}, {"domain", "ip", "hash"})
        self.assertEqual(len(rejected), 1)

    def test_exact_domain_boundaries(self):
        lookup = {Indicator("domain", "example.com")}
        for value in ("example.com.evil", "badexample.com", "sub.example.com", "https://example.com.evil/a", "example.com-evil.test"):
            self.assertEqual(match_indicators({"query_name": value}, lookup), [], value)
        self.assertEqual(match_indicators({"query_name": "EXAMPLE.COM."}, lookup), [(Indicator("domain", "example.com"), "query_name")])
        self.assertTrue(match_indicators({"command_line": "curl https://example.com/path"}, lookup))

    def test_exact_ip_and_hash_boundaries(self):
        lookup = {Indicator("ip", "10.0.0.1"), Indicator("hash", "a" * 64)}
        self.assertFalse(match_indicators({"destination_ip": "10.0.0.10"}, lookup))
        self.assertFalse(match_indicators({"hashes": "a" * 65}, lookup))
        self.assertTrue(match_indicators({"destination_ip": "10.0.0.1"}, lookup))
        self.assertTrue(match_indicators({"hashes": "SHA256=" + "A" * 64}, lookup))

    def test_ipv6_text(self):
        self.assertIn(Indicator("ip", "2001:db8::1"), extract_candidates("Destination=2001:0db8::1"))

    def test_indicator_limit(self):
        with self.assertRaises(ValueError):
            parse_indicators("example.test\nsecond.test", max_indicators=1)

    def test_bundle_extracts_only_supported_entities(self):
        bundle = make_bundle("Test", [{"id": "1", "title": "Test", "entity_values": ["https://Example.Test/x", "203.0.113.42"]}], [{"type": "ip", "value": "2001:db8::1"}, {"type": "person", "value": "Jane Example"}])
        self.assertEqual(len(indicators_from_bundle(bundle)), 3)


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.events = parse_events((BASE / "examples" / "demo.jsonl").read_bytes(), "demo.jsonl")
        self.indicators, _ = parse_indicators((BASE / "examples" / "indicators.txt").read_text())

    def test_demo_covers_nine_hypotheses_and_three_matches(self):
        findings = analyze(self.events, self.indicators)
        self.assertEqual(len(findings), 12)
        # The demo has no Office -> interpreter -> connection chain, so the
        # DH-010 correlation does not fire on it.
        self.assertEqual({item["rule_id"] for item in findings}, {"IOC"} | {rule.id for rule in EVENT_RULES})
        self.assertFalse(any(item["event_index"] <= 4 for item in findings))
        for item in findings:
            self.assertTrue(item["evidence"]["matched_field"])
            self.assertTrue(item["evidence"]["event"])

    def test_benign_process_and_similar_registry_key(self):
        events = [normalize_event(row, index) for index, row in enumerate([
            {"EventID": 1, "Image": "powershell.exe", "ParentImage": "explorer.exe", "CommandLine": "powershell.exe -File maintenance.ps1"},
            {"EventID": 13, "TargetObject": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunMRU\\x"},
            {"EventID": 7045, "ImagePath": "C:\\Program Files\\Trusted\\service.exe"},
            {"EventID": 4698, "TaskContent": "<Task><Hidden>false</Hidden><Command>C:\\Program Files\\Backup\\backup.exe</Command></Task>"},
            {"EventID": 10, "TargetImage": "C:\\Windows\\lsass.exe", "GrantedAccess": "0x1000"},
        ], 1)]
        self.assertEqual(analyze(events, []), [])

    def test_provider_collision_does_not_trigger(self):
        for number in (1, 4688, 7045, 4697, 4698, 1102):
            event = normalize_event({"EventID": number, "ProviderName": "Unrelated-App", "Channel": "Security", "Image": "powershell.exe", "CommandLine": "powershell.exe -enc QUFBQUFBQUFBQUFBQUFBQUFB", "ImagePath": "C:\\Users\\Public\\x.exe", "TaskContent": "<Hidden>true</Hidden>"})
            self.assertEqual(analyze([event], []), [], number)

    def test_disabled_rules(self):
        findings = analyze(self.events, self.indicators, [])
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(item["kind"] == "ioc_match" for item in findings))

    def test_missing_fields_never_raise(self):
        self.assertEqual(analyze([normalize_event({})], []), [])

    def test_finding_identity_includes_event_content(self):
        one = normalize_event({"EventID": 1102, "TimeCreated": "2026-01-01T00:00:00Z"}, 1, "same.json")
        two = normalize_event({"EventID": 1102, "TimeCreated": "2026-01-02T00:00:00Z"}, 1, "same.json")
        self.assertEqual(analyze([one], [])[0]["id"], analyze([one], [])[0]["id"])
        self.assertNotEqual(analyze([one], [])[0]["id"], analyze([two], [])[0]["id"])

    def test_results_cap_is_reported(self):
        event = normalize_event({"EventID": 1102})
        status = {}
        findings = analyze([dict(event, index=i) for i in range(5002)], [], status=status)
        self.assertEqual(len(findings), 5000)
        self.assertTrue(status["limited"])
        self.assertLess(status["scanned_events"], 5002)

    def test_bundle_roundtrip(self):
        findings = analyze(self.events, self.indicators)
        bundle = load_bundle(bundle_bytes(findings, self.indicators))
        self.assertEqual(bundle["producer"], "DetectionHunter")
        self.assertEqual(len(bundle["findings"]), 12)
        self.assertNotIn("raw", json.dumps(bundle))

    def test_timestamp_timezone_required(self):
        self.assertEqual(export_timestamp("2026-01-01T01:00:00+01:00"), "2026-01-01T00:00:00+00:00")
        self.assertEqual(export_timestamp("2026-01-01T01:00:00"), "")
        self.assertEqual(export_timestamp("not-a-date"), "")

    def test_minimized_evidence_and_secret_redaction(self):
        safe = evidence_event({"Password": "should-not-appear", "user": "private-user", "raw": {"token": "secret"}, "command_line": 'tool.exe --password "super secret" token=abcdef /rp anothersecret', "task_content": "<Password>never</Password>"})
        text = json.dumps(safe)
        for secret in ("should-not-appear", "private-user", "super secret", "abcdef", "anothersecret", "never"):
            self.assertNotIn(secret, text)

    def test_csv_formula_mitigation(self):
        data = findings_csv([{"id": "=CMD()", "title": "safe", "computer": "@attack", "entity_values": []}]).decode("utf-8-sig")
        self.assertIn("'=CMD()", data)
        self.assertIn("'@attack", data)

    def test_sqlite_history_has_no_original_records(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"DETECTIONHUNTER_DATA_DIR": directory}):
            findings = analyze(self.events, self.indicators)
            run_id = save_run("Demo", len(self.events), results_bundle(findings, self.indicators))
            self.assertEqual(list_runs()[0]["event_count"], 14)
            self.assertEqual(len(get_run(run_id)["findings"]), 12)
            self.assertNotIn('"raw"', json.dumps(get_run(run_id)))
            clear_history()
            self.assertEqual(list_runs(), [])


if __name__ == "__main__":
    unittest.main()
