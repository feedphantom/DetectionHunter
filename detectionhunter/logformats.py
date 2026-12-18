"""Additional bounded log-format parsers. No event content is executed.

Formats: Windows/Sysmon event XML (including WEF ``wevtutil`` exports),
CEF, LEEF, Zeek (JSON and TSV) and Suricata EVE JSON, plus explicit
Windows Event Forwarding / Winlogbeat JSON lifting.  Every parser only
*reshapes* records into the alias keys :mod:`detectionhunter.ingest`
already normalizes (``DestinationIp``, ``QueryName``, ``Hashes`` ...),
plus a small set of descriptive extras (``log_format``, ``signature``,
``url`` ...).  Nothing is inferred beyond field renaming: a network log
without process telemetry simply has no ``Image``, so host hypotheses
do not fire on it, while exact IoC matching works on the mapped
network/hash fields.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

MAX_LINE = 65_536


class LogFormatParseError(ValueError):
    pass


def _text(value: Any, limit: int = 32_768) -> str:
    if value is None:
        return ""
    return str(value)[:limit]


def _epoch_iso(value: Any) -> str:
    """Epoch seconds/milliseconds -> ISO UTC; anything else stays text."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return _text(value)
    if number > 10_000_000_000:  # milliseconds
        number /= 1000
    try:
        return datetime.fromtimestamp(number, timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return _text(value)


def _hashes(record: dict, *names: str) -> str:
    parts = []
    for name in names:
        value = _text(record.get(name)).strip()
        if value:
            parts.append(f"{name.upper()}={value}")
    return " ".join(parts)


def _host_from_url(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


# ---------------------------------------------------------------- XML

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_event_xml(content: bytes, max_rows: int) -> tuple[list[dict], list[str]]:
    """Sysmon/Windows ``<Event>`` XML, single event or a wrapped list."""
    if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", content.replace(b"\x00", b""), re.I):
        raise LogFormatParseError("XML: DTD/ENTITY no permitidos / DTD and entity declarations are forbidden.")
    try:
        root = ET.fromstring(content)
    except (ET.ParseError, ValueError) as exc:
        raise LogFormatParseError(f"XML no válido / Invalid XML: {str(exc)[:180]}") from exc
    events = [node for node in root.iter() if _local(node.tag) == "Event"]
    if _local(root.tag) == "Event":
        events = [root]
    if not events:
        raise LogFormatParseError(
            "XML sin elementos <Event> / XML contains no <Event> elements; "
            "se espera una exportación Sysmon/Windows (WEF/wevtutil) / "
            "a Sysmon/Windows (WEF/wevtutil) export is expected.")
    if len(events) > max_rows:
        raise LogFormatParseError(f"Demasiados registros / More than {max_rows:,} records; split the export.")
    records: list[dict] = []
    warnings: list[str] = []
    for node in events:
        record: dict[str, Any] = {"log_format": "windows_xml"}
        for section in node:
            name = _local(section.tag)
            if name == "System":
                for child in section:
                    key = _local(child.tag)
                    if key == "Provider":
                        record["ProviderName"] = child.attrib.get("Name", "")
                    elif key == "TimeCreated":
                        record["TimeCreated"] = child.attrib.get("SystemTime", _text(child.text))
                    elif key == "Security":
                        record["User"] = child.attrib.get("UserID", "")
                    elif key in ("EventID", "Channel", "Computer", "EventRecordID"):
                        record[key] = _text(child.text).strip()
            elif name in ("EventData", "UserData", "DebugData"):
                for child in section.iter():
                    if child is section:
                        continue
                    field = child.attrib.get("Name") or _local(child.tag)
                    value = _text(child.text).strip()
                    if value and field not in record:
                        record[field] = value
            elif name == "RenderingInfo":
                for child in section:
                    if _local(child.tag) == "Message" and _text(child.text).strip():
                        record["message"] = _text(child.text).strip()
        records.append(record)
    return records, warnings


# ---------------------------------------------------------------- CEF

_CEF_ESCAPES = {"\\": "\\", "|": "|", "=": "=", "n": "\n", "r": "\r"}


def _cef_unescape(value: str) -> str:
    return re.sub(r"\\(.)", lambda m: _CEF_ESCAPES.get(m.group(1), m.group(1)), value)


def _split_unescaped(value: str, separator: str, limit: int) -> list[str]:
    parts, current, index = [], [], 0
    while index < len(value) and len(parts) < limit:
        char = value[index]
        if char == "\\" and index + 1 < len(value):
            current.append(value[index:index + 2])
            index += 2
        elif char == separator:
            parts.append("".join(current))
            current = []
            index += 1
        else:
            current.append(char)
            index += 1
    parts.append("".join(current) + value[index:])
    return parts


def _parse_extension(text: str) -> dict[str, str]:
    """CEF/LEEF ``key=value`` pairs; values may contain spaces."""
    fields: dict[str, str] = {}
    matches = list(re.finditer(r"(?:^|\s)([A-Za-z][\w.]*)\s*=", text))
    for position, match in enumerate(matches):
        end = matches[position + 1].start() if position + 1 < len(matches) else len(text)
        fields[match.group(1)] = _cef_unescape(text[match.end():end].strip())
    return fields


def parse_cef(text: str, max_rows: int) -> tuple[list[dict], list[str]]:
    records, warnings, skipped = [], [], 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        start = line.find("CEF:")
        if start < 0 or len(line) > MAX_LINE:
            skipped += 1
            continue
        parts = _split_unescaped(line[start:], "|", 7)
        if len(parts) < 8 or not re.fullmatch(r"CEF:\d+", parts[0].strip()):
            skipped += 1
            continue
        extension = _parse_extension(parts[7])
        record: dict[str, Any] = {
            "log_format": "cef",
            "vendor": _cef_unescape(parts[1]), "product": _cef_unescape(parts[2]),
            "event_type": _cef_unescape(parts[4]), "signature": _cef_unescape(parts[5]),
            "severity_label": _cef_unescape(parts[6]),
        }
        record.update(extension)
        mapping = {
            "src": "SourceIp", "dst": "DestinationIp", "spt": "SourcePort",
            "dpt": "DestinationPort", "proto": "Protocol", "dhost": "DestinationHostname",
            "shost": "Computer", "fname": "file_name", "fileHash": "Hashes",
            "msg": "message", "act": "action", "cat": "category",
            "suser": "User", "duser": "User",
        }
        for source_key, target in mapping.items():
            if extension.get(source_key) and not record.get(target):
                record[target] = extension[source_key]
        if extension.get("request"):
            record["url"] = extension["request"]
            if not record.get("DestinationHostname"):
                record["DestinationHostname"] = _host_from_url(extension["request"])
        for time_key in ("rt", "end", "start", "deviceReceiptTime"):
            if extension.get(time_key):
                record["Timestamp"] = _epoch_iso(extension[time_key])
                break
        records.append(record)
        if len(records) > max_rows:
            raise LogFormatParseError(f"Demasiados registros / More than {max_rows:,} records; split the export.")
    if skipped:
        warnings.append(f"CEF: {skipped} línea(s) no reconocida(s) omitida(s) / {skipped} unrecognized line(s) skipped.")
    if not records:
        raise LogFormatParseError("Sin registros CEF reconocidos / No recognized CEF records.")
    return records, warnings


# ---------------------------------------------------------------- LEEF

def parse_leef(text: str, max_rows: int) -> tuple[list[dict], list[str]]:
    records, warnings, skipped = [], [], 0
    for line in text.splitlines():
        line = line.rstrip("\n")
        if not line.strip():
            continue
        start = line.find("LEEF:")
        if start < 0 or len(line) > MAX_LINE:
            skipped += 1
            continue
        rest = line[start:]
        header = rest.split("|", 5)
        if len(header) < 6 or not re.fullmatch(r"LEEF:\d+(?:\.\d+)?", header[0].strip()):
            skipped += 1
            continue
        version = header[0].split(":", 1)[1]
        remainder = header[5]
        delimiter = "\t"
        if version.startswith("2"):
            # LEEF 2.0: LEEF:2.0|Vendor|Product|Version|EventID|<delim>|attrs
            if len(remainder) >= 2 and remainder[1] == "|":
                delimiter, remainder = remainder[0], remainder[2:]
        attributes: dict[str, str] = {}
        for pair in remainder.split(delimiter):
            if "=" in pair:
                key, value = pair.split("=", 1)
                attributes[key.strip()] = value.strip()
        record: dict[str, Any] = {
            "log_format": "leef", "vendor": header[1], "product": header[2],
            "event_type": header[4],
        }
        record.update(attributes)
        mapping = {
            "src": "SourceIp", "dst": "DestinationIp", "srcPort": "SourcePort",
            "dstPort": "DestinationPort", "proto": "Protocol", "usrName": "User",
            "cat": "category", "url": "url", "fileName": "file_name",
            "devTime": "Timestamp", "msg": "message",
        }
        for source_key, target in mapping.items():
            if attributes.get(source_key) and not record.get(target):
                record[target] = attributes[source_key]
        if record.get("Timestamp"):
            record["Timestamp"] = _epoch_iso(record["Timestamp"])
        if record.get("url") and not record.get("DestinationHostname"):
            record["DestinationHostname"] = _host_from_url(record["url"])
        records.append(record)
        if len(records) > max_rows:
            raise LogFormatParseError(f"Demasiados registros / More than {max_rows:,} records; split the export.")
    if skipped:
        warnings.append(f"LEEF: {skipped} línea(s) no reconocida(s) omitida(s) / {skipped} unrecognized line(s) skipped.")
    if not records:
        raise LogFormatParseError("Sin registros LEEF reconocidos / No recognized LEEF records.")
    return records, warnings


# ------------------------------------------------------- Zeek / Suricata

def _zeek_record(record: dict, path: str = "") -> dict:
    out: dict[str, Any] = {"log_format": "zeek", "event_type": path or _text(record.get("_path"))}
    if record.get("ts") is not None:
        out["Timestamp"] = _epoch_iso(record["ts"])
    mapping = {
        "id.orig_h": "SourceIp", "id.resp_h": "DestinationIp",
        "id.orig_p": "SourcePort", "id.resp_p": "DestinationPort",
        "proto": "Protocol", "query": "QueryName", "host": "DestinationHostname",
        "filename": "file_name", "server_name": "DestinationHostname",
    }
    for source_key, target in mapping.items():
        if record.get(source_key) not in (None, "", "-") and not out.get(target):
            out[target] = _text(record[source_key])
    if record.get("uri"):
        host = _text(record.get("host"))
        out["url"] = (f"http://{host}{record['uri']}" if host else _text(record["uri"]))
    hashes = _hashes(record, "md5", "sha1", "sha256")
    if hashes:
        out["Hashes"] = hashes
    if record.get("service"):
        out["category"] = _text(record["service"])
    out["_raw_fields"] = {key: _text(value) for key, value in record.items()
                          if isinstance(value, (str, int, float))}
    return out


def parse_zeek_tsv(text: str, max_rows: int) -> tuple[list[dict], list[str]]:
    fields: list[str] = []
    path = ""
    separator = "\t"
    records, skipped = [], 0
    for line in text.splitlines():
        if line.startswith("#separator"):
            raw = line.split(None, 1)[-1].strip()
            separator = raw.encode().decode("unicode_escape") if "\\x" in raw else raw
        elif line.startswith("#fields"):
            fields = line.split(separator)[1:] if separator in line else line.split()[1:]
            fields = [field.strip() for field in fields]
        elif line.startswith("#path"):
            path = line.split()[-1].strip()
        elif line.startswith("#") or not line.strip():
            continue
        else:
            if not fields or len(line) > MAX_LINE:
                skipped += 1
                continue
            values = line.split(separator)
            if len(values) != len(fields):
                skipped += 1
                continue
            record = {field: ("" if value in ("-", "(empty)") else value)
                      for field, value in zip(fields, values)}
            records.append(_zeek_record(record, path))
            if len(records) > max_rows:
                raise LogFormatParseError(f"Demasiados registros / More than {max_rows:,} records; split the export.")
    warnings = []
    if skipped:
        warnings.append(f"Zeek: {skipped} línea(s) omitida(s) / {skipped} line(s) skipped.")
    if not records:
        raise LogFormatParseError("Sin registros Zeek reconocidos (¿cabecera #fields?) / No recognized Zeek records (missing #fields header?).")
    return records, warnings


def _suricata_record(record: dict) -> dict:
    out: dict[str, Any] = {
        "log_format": "suricata_eve", "event_type": _text(record.get("event_type")),
        "Timestamp": _text(record.get("timestamp")),
        "SourceIp": _text(record.get("src_ip")), "DestinationIp": _text(record.get("dest_ip")),
        "SourcePort": _text(record.get("src_port")), "DestinationPort": _text(record.get("dest_port")),
        "Protocol": _text(record.get("proto")),
    }
    alert = record.get("alert") if isinstance(record.get("alert"), dict) else {}
    if alert:
        out["signature"] = _text(alert.get("signature"))
        out["category"] = _text(alert.get("category"))
        out["severity_label"] = _text(alert.get("severity"))
        out["action"] = _text(alert.get("action"))
    dns = record.get("dns") if isinstance(record.get("dns"), dict) else {}
    if dns.get("rrname"):
        out["QueryName"] = _text(dns["rrname"])
    http = record.get("http") if isinstance(record.get("http"), dict) else {}
    if http.get("hostname"):
        out["DestinationHostname"] = _text(http["hostname"])
    if http.get("url"):
        out["url"] = _text(http["url"])
        if not out.get("DestinationHostname"):
            out["DestinationHostname"] = _host_from_url(out["url"])
    tls = record.get("tls") if isinstance(record.get("tls"), dict) else {}
    if tls.get("sni") and not out.get("DestinationHostname"):
        out["DestinationHostname"] = _text(tls["sni"])
    fileinfo = record.get("fileinfo") if isinstance(record.get("fileinfo"), dict) else {}
    if fileinfo.get("filename"):
        out["file_name"] = _text(fileinfo["filename"])
    hashes = _hashes(fileinfo, "md5", "sha1", "sha256")
    if hashes:
        out["Hashes"] = hashes
    return {key: value for key, value in out.items() if value != ""}


def _wef_record(record: dict) -> dict | None:
    """Lift Winlogbeat/WEF JSON (``winlog.*``) into alias keys."""
    winlog = record.get("winlog")
    if not isinstance(winlog, dict):
        return None
    out: dict[str, Any] = {"log_format": "wef_json"}
    out["EventID"] = _text(winlog.get("event_id"))
    out["ProviderName"] = _text(winlog.get("provider_name"))
    out["Channel"] = _text(winlog.get("channel"))
    out["Computer"] = _text(winlog.get("computer_name"))
    out["Timestamp"] = _text(record.get("@timestamp"))
    event_data = winlog.get("event_data")
    if isinstance(event_data, dict):
        for key, value in event_data.items():
            if isinstance(value, (str, int, float)):
                out[_text(key)] = _text(value)
    message = record.get("message")
    if isinstance(message, str) and message:
        out["message"] = message[:32_768]
    return {key: value for key, value in out.items() if value != ""}


def transform_json_record(record: Any) -> tuple[dict, str] | None:
    """Recognize Zeek JSON / Suricata EVE / WEF JSON inside JSON input.

    Returns ``(reshaped_record, format_name)`` or ``None`` when the
    record is a plain Windows/Sysmon export handled by the existing
    flattening aliases.
    """
    if not isinstance(record, dict):
        return None
    wef = _wef_record(record)
    if wef is not None:
        return wef, "wef_json"
    if "_path" in record or ("id.orig_h" in record and "ts" in record):
        return _zeek_record(record), "zeek"
    if "event_type" in record and (
            "src_ip" in record or "dest_ip" in record
            or any(isinstance(record.get(key), dict)
                   for key in ("alert", "dns", "http", "tls", "flow", "fileinfo"))):
        return _suricata_record(record), "suricata_eve"
    return None


def sniff_text_format(text: str) -> str:
    """Format name for text uploads, or '' when not recognized here."""
    head = [line for line in text.splitlines()[:20] if line.strip()]
    if not head:
        return ""
    joined = "\n".join(head)
    if any("CEF:" in line for line in head):
        return "cef"
    if any("LEEF:" in line for line in head):
        return "leef"
    if joined.startswith("#separator") or "#fields" in joined:
        return "zeek_tsv"
    return ""
