"""Synthetic tests for bounded EVTX ingest, Linux auth.log and DH-011.

All fixtures are generated in code: the EVTX file is assembled byte by
byte (container, chunk, records, BinXML template, substitutions) and
the auth.log lines are written out as text.  Nothing here is a real
log, and no log content is executed.
"""
import binascii
import struct
import unittest
from datetime import datetime, timezone

from detectionhunter.engine import analyze
from detectionhunter.ingest import (
    LogFormatError, parse_events, parse_events_with_warnings,
)
from detectionhunter.sigma import sigma_rules

# ---------------------------------------------------------------- EVTX builder

FILETIME_2026 = int(
    (datetime(2026, 1, 15, 10, 4, tzinfo=timezone.utc)
     - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000
)


def _name_struct(name):
    return struct.pack("<IHH", 0, 0, len(name)) + name.encode("utf-16-le") + b"\x00\x00"


class _Builder:
    """Sequential BinXML emitter that knows its chunk-relative offset."""

    def __init__(self, base):
        self.base = base
        self.buf = bytearray()
        self.name_offsets = {}

    @property
    def pos(self):
        return self.base + len(self.buf)

    def raw(self, data):
        self.buf += data
        return self

    def name_field(self, name):
        if name in self.name_offsets:
            return self.raw(struct.pack("<I", self.name_offsets[name]))
        offset = self.pos + 4  # structure follows the offset field
        self.name_offsets[name] = offset
        return self.raw(struct.pack("<I", offset) + _name_struct(name))

    def substitution(self, index, value_type, optional=False):
        return self.raw(bytes([0x0E if optional else 0x0D])
                        + struct.pack("<HB", index, value_type))

    def literal_string(self, text):
        return self.raw(b"\x05\x01" + struct.pack("<H", len(text))
                        + text.encode("utf-16-le"))

    def element(self, name, content=None, attributes=(), dependency=-1):
        """attributes: list of (name, callable(builder)) value emitters."""
        self.raw(bytes([0x41 if attributes else 0x01])
                 + struct.pack("<hI", dependency, 0))
        self.name_field(name)
        if attributes:
            # Attribute list size must be exact; build it in a scratch
            # builder seeded with the same name cache and offset.
            scratch = _Builder(self.pos + 4)
            scratch.name_offsets = dict(self.name_offsets)
            for position, (attr_name, emit_value) in enumerate(attributes):
                last = position == len(attributes) - 1
                scratch.raw(bytes([0x06 if last else 0x46]))
                scratch.name_field(attr_name)
                emit_value(scratch)
            self.name_offsets = scratch.name_offsets
            self.raw(struct.pack("<I", len(scratch.buf)) + bytes(scratch.buf))
        if content is None:
            return self.raw(b"\x03")  # empty element
        self.raw(b"\x02")
        content(self)
        return self.raw(b"\x04")


def _template_fragment(base):
    """Event/System/EventData skeleton with 11 substitutions."""
    b = _Builder(base)
    b.raw(b"\x0f\x01\x01\x00")

    def system(builder):
        builder.element("Provider", attributes=[
            ("Name", lambda x: x.substitution(0, 0x01)),
            ("Guid", lambda x: x.substitution(1, 0x0F)),
        ])
        builder.element(
            "EventID",
            content=lambda x: x.substitution(2, 0x06),
            attributes=[("Qualifiers", lambda x: x.literal_string("0"))],
        )
        builder.element("TimeCreated", attributes=[
            ("SystemTime", lambda x: x.substitution(3, 0x11)),
        ])
        builder.element("Computer", content=lambda x: x.substitution(4, 0x01))
        builder.element("Channel", content=lambda x: x.substitution(5, 0x01))
        # Dependency identifier: omitted when substitution 10 is null.
        builder.element("Correlation", dependency=10, attributes=[
            ("ActivityID", lambda x: x.substitution(10, 0x0F)),
        ])

    def event_data(builder):
        for label, index, value_type, optional in (
            ("Image", 6, 0x01, False),
            ("CommandLine", 7, 0x01, False),
            ("Optional", 8, 0x01, True),
            ("Tags", 9, 0x81, False),
        ):
            builder.element(
                "Data",
                content=lambda x, i=index, t=value_type, o=optional:
                    x.substitution(i, t, optional=o),
                attributes=[("Name", lambda x, text=label: x.literal_string(text))],
            )

    def event(builder):
        builder.element("System", content=system)
        builder.element("EventData", content=event_data)

    b.element("Event", content=event, attributes=[
        ("xmlns", lambda x: x.literal_string(
            "http://schemas.microsoft.com/win/2004/08/events/event")),
    ])
    b.raw(b"\x00")
    return bytes(b.buf)


def _substitution_array(values):
    """values: list of (type, bytes)."""
    out = struct.pack("<I", len(values))
    for value_type, data in values:
        out += struct.pack("<HBB", len(data), value_type, 0)
    for _value_type, data in values:
        out += data
    return out


def _utf16(text):
    return text.encode("utf-16-le")


def _values(**overrides):
    values = [
        (0x01, _utf16("Microsoft-Windows-Sysmon")),
        (0x0F, bytes(range(16))),
        (0x06, struct.pack("<H", 1)),
        (0x11, struct.pack("<Q", FILETIME_2026)),
        (0x01, _utf16("DEMO-PC")),
        (0x01, _utf16("Microsoft-Windows-Sysmon/Operational")),
        (0x01, _utf16(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")),
        (0x01, _utf16("powershell.exe -enc QUFBQUFBQUFBQUFBQUFBQUFB")),
        (0x00, b""),
        (0x81, _utf16("one") + b"\x00\x00" + _utf16("two") + b"\x00\x00"),
        (0x00, b""),
    ]
    for index, value in overrides.items():
        values[int(index)] = value
    return values


def _record(record_id, binxml):
    size = 24 + len(binxml) + 4
    padding = (-size) % 8
    size += padding
    return (
        b"\x2a\x2a\x00\x00" + struct.pack("<I", size)
        + struct.pack("<Q", record_id) + struct.pack("<Q", FILETIME_2026)
        + binxml + b"\x00" * padding + struct.pack("<I", size)
    )


def build_evtx(second_values=None, extra_records=(), corrupt_crc=False):
    """One chunk, two records: inline template, then cached template."""
    chunk = bytearray(65_536)
    records_at = 512
    # Record 1: fragment + template instance with inline definition.
    instance_at = records_at + 24 + 4
    definition_at = instance_at + 1 + 1 + 4 + 4
    fragment = _template_fragment(definition_at + 24)
    definition = struct.pack("<I", 0) + bytes(range(16, 32)) \
        + struct.pack("<I", len(fragment)) + fragment
    binxml1 = (
        b"\x0f\x01\x01\x00" + b"\x0c\x01" + struct.pack("<I", 7)
        + struct.pack("<I", definition_at) + definition
        + _substitution_array(_values()) + b"\x00"
    )
    record1 = _record(101, binxml1)
    # Record 2: same template by cached offset, optional value present.
    values2 = second_values if second_values is not None else _values(**{
        "2": (0x06, struct.pack("<H", 22)),
        "4": (0x01, _utf16("DEMO-PC2")),
        "6": (0x01, _utf16(r"C:\Demo\browser.exe")),
        "7": (0x01, _utf16("browser.exe https://example.test/")),
        "8": (0x01, _utf16("present")),
        "10": (0x0F, bytes(range(32, 48))),
    })
    binxml2 = (
        b"\x0f\x01\x01\x00" + b"\x0c\x01" + struct.pack("<I", 7)
        + struct.pack("<I", definition_at)
        + _substitution_array(values2) + b"\x00"
    )
    record2 = _record(102, binxml2)
    records = record1 + record2 + b"".join(extra_records)
    chunk[records_at:records_at + len(records)] = records
    free_space = records_at + len(records)
    chunk[0:8] = b"ElfChnk\x00"
    struct.pack_into("<Q", chunk, 8, 101)
    struct.pack_into("<Q", chunk, 16, 102)
    struct.pack_into("<I", chunk, 40, 128)
    struct.pack_into("<I", chunk, 44, free_space - len(record2))
    struct.pack_into("<I", chunk, 48, free_space)
    records_crc = binascii.crc32(bytes(chunk[512:free_space])) & 0xFFFFFFFF
    struct.pack_into("<I", chunk, 52, records_crc ^ (1 if corrupt_crc else 0))
    chunk_crc = binascii.crc32(bytes(chunk[:120]) + bytes(chunk[128:512])) & 0xFFFFFFFF
    struct.pack_into("<I", chunk, 124, chunk_crc)

    header = bytearray(4096)
    header[0:8] = b"ElfFile\x00"
    struct.pack_into("<I", header, 32, 128)
    struct.pack_into("<HH", header, 36, 1, 3)
    struct.pack_into("<HH", header, 40, 4096, 1)
    struct.pack_into("<I", header, 124,
                     binascii.crc32(bytes(header[:120])) & 0xFFFFFFFF)
    return bytes(header) + bytes(chunk)


class EvtxTests(unittest.TestCase):
    def test_inline_and_cached_template_records_normalize(self):
        result = parse_events_with_warnings(build_evtx(), "demo.evtx")
        self.assertEqual(result.warnings, [])
        self.assertEqual(len(result.events), 2)
        first, second = result.events
        self.assertEqual(first["event_id"], 1)
        self.assertEqual(first["provider"], "Microsoft-Windows-Sysmon")
        self.assertEqual(first["channel"], "Microsoft-Windows-Sysmon/Operational")
        self.assertEqual(first["computer"], "DEMO-PC")
        self.assertEqual(first["timestamp"], "2026-01-15T10:04:00Z")
        self.assertIn("powershell.exe", first["image"])
        self.assertIn("-enc", first["command_line"])
        # Optional null substitution and null dependency omit elements;
        # the string array repeats the Data element.
        data = first["raw"]["Event"]["EventData"]["Data"]
        labels = [item["@Name"] for item in data]
        self.assertEqual(labels, ["Image", "CommandLine", "Tags", "Tags"])
        self.assertNotIn("Correlation", first["raw"]["Event"]["System"])
        self.assertEqual(second["event_id"], 22)
        self.assertEqual(second["computer"], "DEMO-PC2")
        labels2 = [item["@Name"] for item in second["raw"]["Event"]["EventData"]["Data"]]
        self.assertIn("Optional", labels2)
        self.assertIn("Correlation", second["raw"]["Event"]["System"])
        # The decoded record feeds the existing hypotheses.
        findings = analyze(result.events, [])
        self.assertEqual([item["rule_id"] for item in findings], ["DH-001"])

    def test_evtx_detected_by_magic_without_extension(self):
        events = parse_events(build_evtx(), "upload.bin")
        self.assertEqual(len(events), 2)

    def test_corrupt_record_is_skipped_with_warning(self):
        bad = _record(103, b"\x0f\x01\x01\x00\x7f\x00")  # unknown token
        result = parse_events_with_warnings(
            build_evtx(extra_records=[bad]), "demo.evtx")
        self.assertEqual(len(result.events), 2)
        self.assertTrue(any("omitido" in warning for warning in result.warnings))

    def test_crc_mismatch_warns_but_still_parses(self):
        result = parse_events_with_warnings(
            build_evtx(corrupt_crc=True), "demo.evtx")
        self.assertEqual(len(result.events), 2)
        self.assertTrue(any("CRC-32" in warning for warning in result.warnings))

    def test_bad_magic_and_empty_evtx_fail_with_guidance(self):
        with self.assertRaisesRegex(LogFormatError, "EVTX"):
            parse_events(b"{}", "a.evtx")
        header_only = build_evtx()[:4096]
        with self.assertRaisesRegex(LogFormatError, "JSON/CSV"):
            parse_events(header_only, "empty.evtx")

    def test_record_limit_is_enforced(self):
        with self.assertRaisesRegex(LogFormatError, "records"):
            parse_events(build_evtx(), "demo.evtx", max_rows=1)

    def test_unsupported_substitution_type_skips_record_not_file(self):
        values = _values(**{"6": (0x23, b"\x00" * 4)})  # EvtXml: unsupported
        result = parse_events_with_warnings(
            build_evtx(second_values=values), "demo.evtx")
        # First record still decodes; second is skipped with a warning.
        self.assertEqual(len(result.events), 1)
        self.assertTrue(result.warnings)


# ---------------------------------------------------------------- auth.log

def auth_lines(failures=12, *, host="demo-host", ip="203.0.113.10",
               user="admin", accepted=True, start_minute=0):
    lines = []
    for index in range(failures):
        minute = start_minute + index
        lines.append(
            f"Jan 15 10:{minute:02d}:04 {host} sshd[123]: Invalid user "
            f"{user} from {ip} port 51234")
        lines.append(
            f"Jan 15 10:{minute:02d}:05 {host} sshd[123]: Failed password "
            f"for invalid user {user} from {ip} port 51234 ssh2")
    if accepted:
        lines.append(
            f"Jan 15 10:{start_minute + failures + 2:02d}:05 {host} "
            f"sshd[124]: Accepted password for demo from {ip} port 51235 ssh2")
    return lines


class LinuxAuthTests(unittest.TestCase):
    def test_sshd_sudo_su_normalize_and_other_programs_warn(self):
        text = "\n".join(auth_lines(2) + [
            "Jan 15 11:00:01 demo-host sudo: demo : TTY=pts/0 ; "
            "PWD=/home/demo ; USER=root ; COMMAND=/usr/bin/id",
            "Jan 15 11:01:01 demo-host sudo: pam_unix(sudo:auth): "
            "authentication failure; logname=demo uid=1000 euid=0 "
            "tty=pts/0 ruser=demo rhost= user=demo",
            "Jan 15 11:02:01 demo-host su: pam_unix(su:session): session "
            "opened for user root by demo(uid=1000)",
            "Jan 15 11:03:01 demo-host su[999]: FAILED SU (to root) demo on pts/0",
            "Jan 15 11:04:01 demo-host CRON[9]: (root) CMD (true)",
            "not a syslog line",
        ]) + "\n"
        result = parse_events_with_warnings(text.encode(), "auth.log")
        outcomes = [event["auth_outcome"] for event in result.events]
        self.assertEqual(outcomes.count("failed"), 2)
        self.assertEqual(outcomes.count("invalid_user"), 2)
        self.assertIn("sudo_command", outcomes)
        self.assertIn("auth_failure", outcomes)
        self.assertIn("session_opened", outcomes)
        self.assertIn("su_failure", outcomes)
        sudo = next(e for e in result.events if e["auth_outcome"] == "sudo_command")
        self.assertEqual(sudo["command_line"], "/usr/bin/id")
        self.assertEqual(sudo["user"], "root")
        self.assertEqual(sudo["auth_actor"], "demo")
        failed = next(e for e in result.events if e["auth_outcome"] == "failed")
        self.assertEqual(failed["source_ip"], "203.0.113.10")
        self.assertEqual(failed["computer"], "demo-host")
        # BSD timestamps are never promoted to an absolute time.
        self.assertEqual(failed["timestamp"], "")
        self.assertEqual(failed["auth_timestamp_basis"], "naive")
        self.assertEqual(len(result.warnings), 2)

    def test_iso_timestamp_with_zone_normalizes_to_utc(self):
        text = ("2026-01-15T11:04:05.123456+01:00 demo-host sshd[1]: "
                "Accepted publickey for demo from 2001:db8::1 port 22 ssh2\n")
        event = parse_events(text.encode(), "secure.log")[0]
        self.assertEqual(event["timestamp"], "2026-01-15T10:04:05.123456+00:00")
        self.assertEqual(event["auth_timestamp_basis"], "timezone")
        self.assertEqual(event["source_ip"], "2001:db8::1")

    def test_no_recognized_records_fails_with_warning_detail(self):
        text = "Jan 15 11:04:01 demo-host CRON[9]: (root) CMD (true)\n"
        with self.assertRaisesRegex(LogFormatError, "sshd/sudo/su"):
            parse_events(text.encode(), "auth.log")

    def test_dh011_burst_with_accepted_after_and_sigma_draft(self):
        text = "\n".join(auth_lines(12)) + "\n"
        events = parse_events(text.encode(), "auth.log")
        findings = analyze(events, [])
        self.assertEqual([item["rule_id"] for item in findings], ["DH-011"])
        finding = findings[0]
        self.assertEqual(finding["severity"], "high")  # accepted afterwards
        self.assertEqual(finding["entity_values"], ["203.0.113.10"])
        evidence = finding["evidence"]["ssh_brute_force"]
        # 11 failures inside the first 10-minute window; the paired
        # Invalid-user lines are supporting evidence, not attempts.
        self.assertEqual(evidence["attempts_in_window"], 11)
        self.assertEqual(evidence["total_failed_attempts_from_source"], 12)
        self.assertEqual(evidence["supporting_invalid_user_or_max_attempts_lines"], 11)
        self.assertTrue(evidence["accepted_after_failures"])
        self.assertEqual(evidence["timestamp_basis"], "naive")
        self.assertEqual(evidence["first_attempt_at"], "Jan 15 10:00:05")
        rules = sigma_rules(findings)
        self.assertEqual(len(rules), 1)
        yaml_text = rules[0].yaml_text
        self.assertIn('product: "linux"', yaml_text)
        self.assertIn('service: "sshd"', yaml_text)
        self.assertIn("Failed password for", yaml_text)
        self.assertIn('level: "low"', yaml_text)
        # No payload from the log lines in the draft.
        self.assertNotIn("203.0.113.10", yaml_text)
        self.assertNotIn("admin", yaml_text)
        self.assertNotIn("demo-host", yaml_text)

    def test_dh011_threshold_window_and_grouping_guards(self):
        # Nine failures: below threshold.
        events = parse_events(("\n".join(auth_lines(9, accepted=False)) + "\n").encode(), "auth.log")
        self.assertEqual(analyze(events, []), [])
        # Twelve failures spread one per two minutes: no 10-minute window.
        lines = []
        for index in range(12):
            lines.append(
                f"Jan 15 10:{index * 2:02d}:05 demo-host sshd[1]: Failed "
                "password for demo from 203.0.113.10 port 22 ssh2")
        events = parse_events(("\n".join(lines) + "\n").encode(), "auth.log")
        self.assertEqual(analyze(events, []), [])
        # Same source, two hosts: neither host reaches the threshold.
        lines = auth_lines(6, host="host-a", accepted=False) \
            + auth_lines(6, host="host-b", accepted=False)
        events = parse_events(("\n".join(lines) + "\n").encode(), "auth.log")
        self.assertEqual(analyze(events, []), [])
        # Disabled rule does not fire.
        events = parse_events(("\n".join(auth_lines(12)) + "\n").encode(), "auth.log")
        self.assertEqual(analyze(events, [], []), [])
        only = analyze(events, [], ["DH-011"])
        self.assertEqual([item["rule_id"] for item in only], ["DH-011"])

    def test_dh011_medium_without_acceptance_and_spraying_users(self):
        lines = []
        for index in range(10):
            lines.append(
                f"2026-01-15T10:{index:02d}:05+00:00 demo-host sshd[1]: "
                f"Failed publickey for user{index} from 198.51.100.7 "
                "port 22 ssh2")
        events = parse_events(("\n".join(lines) + "\n").encode(), "auth.log")
        findings = analyze(events, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")
        evidence = findings[0]["evidence"]["ssh_brute_force"]
        self.assertEqual(evidence["distinct_target_user_count"], 10)
        self.assertEqual(evidence["timestamp_basis"], "timezone")
        self.assertTrue(evidence["first_attempt_at"].endswith("Z"))
        yaml_text = sigma_rules(findings)[0].yaml_text
        self.assertIn("Failed publickey for", yaml_text)
        self.assertNotIn("198.51.100.7", yaml_text)


if __name__ == "__main__":
    unittest.main()
