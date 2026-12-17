"""Synthetic tests for -enc decoding evidence and DH-010 correlation.

Every payload and event here is inert demo data (example.test,
203.0.113.0/24 documentation addresses, Write-Output 'DEMO').  Nothing is
executed or contacted.
"""
import base64
import json
import unittest
from pathlib import Path

from detectionhunter.correlation import WINDOW_MINUTES, correlate
from detectionhunter.engine import analyze, bundle_bytes
from detectionhunter.ingest import normalize_event, parse_events
from detectionhunter.powershell import MAX_DECODED_CHARS, decode_payload, decoded_powershell_evidence
from detectionhunter.sigma import sigma_rules

BASE = Path(__file__).resolve().parent.parent
DEMO_PAYLOAD = base64.b64encode("Write-Output 'DEMO'".encode("utf-16-le")).decode()


def encoded(text: str, encoding: str = "utf-16-le") -> str:
    return base64.b64encode(text.encode(encoding)).decode()


def event(row, index=1):
    return normalize_event(row, index, "synthetic.jsonl")


def powershell_event(command, index=1, **extra):
    row = {
        "EventID": 1,
        "ProviderName": "Microsoft-Windows-Sysmon",
        "UtcTime": "2026-01-15T10:00:00Z",
        "Computer": "DEMO-PC",
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "ParentImage": "C:\\Windows\\explorer.exe",
        "CommandLine": command,
    }
    row.update(extra)
    return event(row, index)


def chain_events(anchor_extra=None, connection_extra=None, connection_time="2026-01-15T10:03:00Z"):
    anchor = {
        "EventID": 1,
        "ProviderName": "Microsoft-Windows-Sysmon",
        "UtcTime": "2026-01-15T10:00:00Z",
        "Computer": "DEMO-PC",
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "ParentImage": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE",
        "ProcessId": "4242",
        "ProcessGuid": "{11111111-2222-3333-4444-555555555555}",
        "CommandLine": f"powershell.exe -EncodedCommand {DEMO_PAYLOAD}",
    }
    connection = {
        "EventID": 3,
        "ProviderName": "Microsoft-Windows-Sysmon",
        "UtcTime": connection_time,
        "Computer": "DEMO-PC",
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "ProcessId": "4242",
        "ProcessGuid": "{11111111-2222-3333-4444-555555555555}",
        "Protocol": "tcp",
        "DestinationIp": "203.0.113.42",
        "DestinationPort": "443",
    }
    anchor.update(anchor_extra or {})
    connection.update(connection_extra or {})
    return [event(anchor, 1), event(connection, 2)]


def rule_ids(findings):
    return [item["rule_id"] for item in findings]


class DecodingTests(unittest.TestCase):
    def test_utf16le_payload_decoded_as_evidence(self):
        findings = analyze([powershell_event(f"powershell.exe -EncodedCommand {DEMO_PAYLOAD}")], [])
        self.assertEqual(rule_ids(findings), ["DH-001"])
        decoded = findings[0]["evidence"]["decoded_powershell"][0]
        self.assertEqual(decoded["status"], "decoded")
        self.assertEqual(decoded["encoding"], "utf-16le")
        self.assertEqual(decoded["decoded_text"], "Write-Output 'DEMO'")
        self.assertFalse(decoded["executed"])
        self.assertIn("utf-16le", findings[0]["summary"])

    def test_flag_variants(self):
        for command in (
            f"powershell.exe -enc {DEMO_PAYLOAD}",
            f"powershell.exe -e {DEMO_PAYLOAD}",
            f"powershell.exe -enco {DEMO_PAYLOAD}",
            f"powershell.exe -enc:{DEMO_PAYLOAD}",
            f'pwsh.exe /EncodedCommand "{DEMO_PAYLOAD}"',
            f"powershell.exe -NoProfile -enc {DEMO_PAYLOAD} -WindowStyle Hidden",
        ):
            with self.subTest(command=command):
                evidence = decoded_powershell_evidence(command)
                self.assertEqual(len(evidence), 1)
                self.assertEqual(evidence[0]["decoded_text"], "Write-Output 'DEMO'")

    def test_execution_policy_is_not_an_encoded_command(self):
        self.assertEqual(
            decoded_powershell_evidence("powershell.exe -ExecutionPolicy Bypass -File maintenance.ps1"),
            [],
        )
        self.assertEqual(analyze([powershell_event("powershell.exe -ExecutionPolicy Bypass -File x.ps1")], []), [])

    def test_missing_padding_repaired_and_noted(self):
        evidence = decoded_powershell_evidence(f"powershell.exe -enc {DEMO_PAYLOAD.rstrip('=')}")
        self.assertTrue(evidence[0]["padding_repaired"])
        self.assertEqual(evidence[0]["decoded_text"], "Write-Output 'DEMO'")

    def test_utf8_fallback_is_labelled(self):
        evidence = decode_payload(encoded("Write-Output 'DEMO' # utf8", "utf-8"))
        self.assertEqual(evidence["encoding"], "utf-8")
        self.assertEqual(evidence["status"], "decoded")

    def test_invalid_payload_still_reports_flag_without_crashing(self):
        # Valid Base64 alphabet, but the bytes are not text.
        binary = base64.b64encode(bytes(range(256))).decode()
        findings = analyze([powershell_event(f"powershell.exe -enc {binary}")], [])
        self.assertEqual(rule_ids(findings), ["DH-001"])
        decoded = findings[0]["evidence"]["decoded_powershell"][0]
        self.assertEqual(decoded["status"], "failed")
        self.assertNotIn("decoded_text", decoded)
        self.assertIn("Decoding failed", findings[0]["summary"])

    def test_oversized_payload_is_not_decoded(self):
        evidence = decode_payload("QQ==" * 5000)
        self.assertEqual(evidence["status"], "failed")
        self.assertIn("exceeds", evidence["error"])

    def test_decoded_text_bounded_and_secrets_redacted(self):
        payload = encoded("Write-Output 'x'; $password = 'synthetic-secret'; " + "A" * 6000)
        evidence = decode_payload(payload)
        self.assertTrue(evidence["truncated"])
        self.assertLessEqual(len(evidence["decoded_text"]), MAX_DECODED_CHARS + 20)
        self.assertNotIn("synthetic-secret", evidence["decoded_text"])

    def test_nested_encoded_command_decoded_one_level(self):
        inner = encoded("Write-Output 'INNER'")
        outer = encoded(f"powershell.exe -enc {inner}")
        evidence = decode_payload(outer)
        self.assertEqual(evidence["nested"][0]["decoded_text"], "Write-Output 'INNER'")

    def test_decoded_evidence_attached_to_other_findings_of_event(self):
        office = powershell_event(
            f"powershell.exe -enc {DEMO_PAYLOAD}",
            ParentImage="C:\\Program Files\\Microsoft Office\\EXCEL.EXE",
        )
        findings = analyze([office], [])
        self.assertEqual(sorted(rule_ids(findings)), ["DH-001", "DH-003"])
        for finding in findings:
            self.assertEqual(
                finding["evidence"]["decoded_powershell"][0]["decoded_text"],
                "Write-Output 'DEMO'",
            )

    def test_sigma_draft_contains_neither_payload_nor_decoded_text(self):
        findings = analyze([powershell_event(f"powershell.exe -EncodedCommand {DEMO_PAYLOAD}")], [])
        rules = sigma_rules(findings)
        self.assertEqual(len(rules), 1)
        self.assertNotIn(DEMO_PAYLOAD[:16], rules[0].yaml_text)
        self.assertNotIn("Write-Output", rules[0].yaml_text)

    def test_bundle_carries_decoded_evidence_without_raw_event(self):
        findings = analyze([powershell_event(f"powershell.exe -enc {DEMO_PAYLOAD}")], [])
        bundle = json.loads(bundle_bytes(findings))
        text = json.dumps(bundle)
        self.assertIn("Write-Output 'DEMO'", text)
        self.assertNotIn('"raw"', text)


class CorrelationTests(unittest.TestCase):
    def test_office_interpreter_connection_chain(self):
        findings = analyze(chain_events(), [])
        self.assertIn("DH-010", rule_ids(findings))
        chain = next(item for item in findings if item["rule_id"] == "DH-010")
        self.assertEqual(chain["severity"], "high")
        self.assertEqual(chain["entity_values"], ["203.0.113.42"])
        evidence = chain["evidence"]["correlation"]
        self.assertEqual(evidence["window_minutes"], WINDOW_MINUTES)
        self.assertEqual(evidence["connection_count"], 1)
        self.assertEqual(evidence["identity_basis"], "process_guid")
        self.assertEqual(
            [step["role"] for step in evidence["chain"]],
            ["office_starts_interpreter", "network_connection"],
        )
        self.assertEqual(evidence["chain"][1]["seconds_after_start"], 180)
        # The anchor's decoded -enc evidence rides along on the chain.
        self.assertEqual(
            chain["evidence"]["decoded_powershell"][0]["decoded_text"],
            "Write-Output 'DEMO'",
        )

    def test_example_file_produces_chain_with_dns_and_network(self):
        events = parse_events((BASE / "examples" / "correlation-chain.jsonl").read_bytes(), "correlation-chain.jsonl")
        findings = analyze(events, [])
        chain = next(item for item in findings if item["rule_id"] == "DH-010")
        evidence = chain["evidence"]["correlation"]
        self.assertEqual(evidence["connection_count"], 2)
        self.assertEqual(
            [step["role"] for step in evidence["chain"]],
            ["office_starts_interpreter", "dns_query", "network_connection"],
        )
        self.assertEqual(chain["entity_values"], ["example.test", "203.0.113.42"])

    def test_window_boundary(self):
        at_limit = chain_events(connection_time="2026-01-15T10:10:00Z")
        self.assertIn("DH-010", rule_ids(analyze(at_limit, [])))
        past_limit = chain_events(connection_time="2026-01-15T10:10:01Z")
        self.assertNotIn("DH-010", rule_ids(analyze(past_limit, [])))
        before = chain_events(connection_time="2026-01-15T09:59:59Z")
        self.assertNotIn("DH-010", rule_ids(analyze(before, [])))

    def test_guards_prevent_weak_chains(self):
        cases = {
            "different host": {"connection_extra": {"Computer": "OTHER-PC"}},
            "missing host": {"connection_extra": {"Computer": ""}},
            "naive timestamp": {"connection_time": "2026-01-15T10:03:00"},
            "different image": {"connection_extra": {"Image": "C:\\Windows\\System32\\curl.exe"}},
            "pid mismatch": {"connection_extra": {"ProcessId": "9999"}},
            "guid mismatch": {"connection_extra": {"ProcessGuid": "{99999999-8888-7777-6666-555555555555}"}},
            "unrelated provider": {"connection_extra": {"ProviderName": "Unrelated-App"}},
            "non-office parent": {"anchor_extra": {"ParentImage": "C:\\Windows\\explorer.exe"}},
        }
        for name, kwargs in cases.items():
            with self.subTest(case=name):
                self.assertNotIn("DH-010", rule_ids(analyze(chain_events(**kwargs), [])))

    def test_image_only_identity_when_no_pid_or_guid(self):
        events = chain_events(
            anchor_extra={"ProcessId": "", "ProcessGuid": ""},
            connection_extra={"ProcessId": "", "ProcessGuid": ""},
        )
        findings = analyze(events, [])
        chain = next(item for item in findings if item["rule_id"] == "DH-010")
        self.assertEqual(chain["evidence"]["correlation"]["identity_basis"], "image_only")

    def test_dns_only_chain_and_connection_evidence_cap(self):
        events = chain_events()
        for offset in range(7):
            events.append(event({
                "EventID": 22,
                "ProviderName": "Microsoft-Windows-Sysmon",
                "UtcTime": f"2026-01-15T10:0{offset}:30Z",
                "Computer": "DEMO-PC",
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "ProcessId": "4242",
                "QueryName": f"host{offset}.example.test",
            }, 10 + offset))
        findings = analyze(events, [])
        chains = [item for item in findings if item["rule_id"] == "DH-010"]
        self.assertEqual(len(chains), 1)
        evidence = chains[0]["evidence"]["correlation"]
        self.assertEqual(evidence["connection_count"], 8)
        self.assertEqual(evidence["connections_shown"], 5)
        self.assertEqual(len(evidence["chain"]), 6)

    def test_disabled_correlation_and_correlation_only(self):
        events = chain_events()
        without = analyze(events, [], ["DH-001", "DH-003"])
        self.assertNotIn("DH-010", rule_ids(without))
        only = analyze(events, [], ["DH-010"])
        self.assertEqual(rule_ids(only), ["DH-010"])

    def test_correlation_finding_produces_no_sigma_draft(self):
        findings = analyze(chain_events(), [], ["DH-010"])
        self.assertEqual(sigma_rules(findings), [])

    def test_correlate_ignores_events_without_timestamps(self):
        events = chain_events(connection_time="")
        self.assertEqual(correlate(events), [])


if __name__ == "__main__":
    unittest.main()
