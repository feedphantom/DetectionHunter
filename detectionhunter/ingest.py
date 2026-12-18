"""Bounded parsers and normalization. No event content is ever executed."""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .evtx import EvtxError, parse_evtx
from .linux_auth import parse_linux_auth
from .logformats import (
    LogFormatParseError,
    parse_cef,
    parse_event_xml,
    parse_leef,
    parse_zeek_tsv,
    sniff_text_format,
    transform_json_record,
)

MAX_BYTES = 10 * 1024 * 1024
MAX_ROWS = 25_000
MAX_FIELD = 32_768


class LogFormatError(ValueError):
    pass


def _key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _scalar(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        text = str(value)
        if len(text) > MAX_FIELD:
            raise LogFormatError(f"Campo demasiado largo / Field exceeds {MAX_FIELD:,} characters; reduce the export.")
        return text
    if isinstance(value, dict):
        for key in ("#text", "Value", "value", "_", "text"):
            if key in value:
                return _scalar(value[key])
    return ""


def _flatten(record: dict) -> dict[str, str]:
    flat: dict[str, str] = {}
    count = 0

    def walk(value: Any, path: str = "", depth: int = 0) -> None:
        nonlocal count
        count += 1
        if depth > 16 or count > 2000:
            raise LogFormatError("Registro demasiado complejo / Record nesting or field limit exceeded (16 / 2000).")
        if isinstance(value, dict):
            # XML-to-JSON EventData.Data: { @Name: Image, #text: ... }
            named = value.get("@Name", value.get("Name"))
            if named is not None and ("#text" in value or "Value" in value):
                flat[_key(str(named))] = _scalar(value)
            for name, child in value.items():
                full = f"{path}.{name}" if path else str(name)
                scalar = _scalar(child)
                if scalar:
                    flat[_key(full)] = scalar
                    flat.setdefault(_key(str(name)), scalar)
                if isinstance(child, (dict, list)):
                    walk(child, full, depth + 1)
        elif isinstance(value, list):
            for child in value:
                walk(child, path, depth + 1)

    walk(record)
    return flat


ALIASES = {
    "event_id": ("Event.System.EventID", "System.EventID", "EventID", "EventCode", "event_id", "Id", "winlog.event_id"),
    "provider": ("Event.System.Provider.@Name", "System.Provider.Name", "ProviderName", "Provider", "winlog.provider_name"),
    "channel": ("Event.System.Channel", "System.Channel", "Channel", "LogName", "winlog.channel"),
    "timestamp": ("UtcTime", "Event.System.TimeCreated.@SystemTime", "System.TimeCreated.SystemTime", "TimeCreated.SystemTime", "SystemTime", "TimeCreated", "@timestamp", "Timestamp"),
    "computer": ("Event.System.Computer", "System.Computer", "Computer", "MachineName", "host.name", "winlog.computer_name"),
    "image": ("Image", "NewProcessName", "ProcessName", "process.executable"),
    "parent_image": ("ParentImage", "ParentProcessName", "CreatorProcessName", "process.parent.executable"),
    "command_line": ("CommandLine", "ProcessCommandLine", "process.command_line"),
    "parent_command_line": ("ParentCommandLine", "process.parent.command_line"),
    "query_name": ("QueryName", "DnsQuery", "dns.question.name"),
    "destination_ip": ("DestinationIp", "DestinationAddress", "DestIp", "IpAddress", "destination.ip"),
    "destination_hostname": ("DestinationHostname", "DestinationHostName", "DestinationDomain", "destination.domain"),
    "source_ip": ("SourceIp", "SourceAddress", "source.ip"),
    "hashes": ("Hashes", "Hash", "SHA256", "SHA1", "MD5", "process.hash.sha256"),
    "target_object": ("TargetObject", "ObjectName", "RegistryKey", "registry.path"),
    "details": ("Details", "NewValue"),
    "service_name": ("ServiceName",),
    "service_image": ("ImagePath", "ServiceFileName", "ServiceImagePath"),
    "task_name": ("TaskName",),
    "task_content": ("TaskContent", "TaskContentNew"),
    "user": ("User", "SubjectUserName", "TargetUserName", "user.name"),
    "logon_type": ("LogonType",),
    "target_image": ("TargetImage",),
    "granted_access": ("GrantedAccess",),
    "process_id": ("ProcessId", "process.pid"),
    "process_guid": ("ProcessGuid",),
    "parent_process_id": ("ParentProcessId", "process.parent.pid"),
    "parent_process_guid": ("ParentProcessGuid",),
    "destination_port": ("DestinationPort", "destination.port"),
    "source_port": ("SourcePort", "source.port"),
    "protocol": ("Protocol", "network.protocol"),
}

# Fields produced by the Linux auth parser that travel with the event
# alongside the shared Windows/Sysmon model.  ``auth_timestamp`` may be
# naive (BSD syslog has no year/zone); it is never exported as an
# absolute time, only compared relatively by the DH-011 correlation.
AUTH_FIELDS = (
    "auth_program", "auth_outcome", "auth_method", "auth_actor",
    "auth_note", "auth_timestamp", "auth_timestamp_basis",
    "auth_timestamp_text", "invalid_user",
)

# Descriptive fields from the network/CEF/LEEF/XML adapters.  They are
# evidence context (and IoC-matchable where listed in indicators.py),
# never a substitute for host telemetry the format does not carry.
EXTRA_FIELDS = (
    "log_format", "event_type", "signature", "category", "action",
    "url", "file_name", "vendor", "product", "severity_label", "message",
)


def normalize_event(record: dict, index: int = 1, source_file: str = "upload") -> dict:
    if not isinstance(record, dict):
        raise LogFormatError(f"El registro {index} no es un objeto / Record {index} must be an object.")
    flat = _flatten(record)
    event: dict[str, Any] = {"index": index, "source_file": source_file, "raw": record}
    for field, names in ALIASES.items():
        event[field] = next((flat[_key(name)] for name in names if flat.get(_key(name))), "")
    # Also support ECS nested event.code without treating a record identifier as an event id.
    if not event["event_id"]:
        event["event_id"] = flat.get("eventcode", "")
    match = re.fullmatch(r"\s*(\d+)(?:\.0)?\s*", event["event_id"])
    event["event_id"] = int(match.group(1)) if match else None
    raw_time = event["timestamp"]
    ps_date = re.fullmatch(r"/Date\((\d+)(?:[+-]\d{4})?\)/", raw_time)
    if ps_date:
        try:
            event["timestamp"] = datetime.fromtimestamp(int(ps_date.group(1)) / 1000, timezone.utc).isoformat()
        except (ValueError, OverflowError, OSError):
            pass
    for name in AUTH_FIELDS:
        if name in record:
            event[name] = record[name]
    for name in EXTRA_FIELDS:
        if record.get(name) not in (None, ""):
            event[name] = _scalar(record[name])
    return event


@dataclass
class ParseResult:
    """Events plus non-fatal ingest warnings (skipped records/lines)."""

    events: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _normalize_records(records, filename, warnings, *, evtx=False):
    events = []
    skipped = 0
    for index, record in enumerate(records, 1):
        try:
            event = normalize_event(record, index, filename)
        except LogFormatError:
            skipped += 1
            continue
        if evtx and not event["timestamp"] and record.get("_evtx_written_at"):
            event["timestamp"] = record["_evtx_written_at"]
        events.append(event)
    if skipped:
        warnings.append(
            f"{skipped} registro(s) omitido(s) por campos demasiado largos "
            f"o complejos / {skipped} record(s) skipped for oversized or "
            "over-complex fields."
        )
    return events


def _parse_evtx_events(content, filename, max_rows):
    try:
        result = parse_evtx(content, max_records=max_rows)
    except EvtxError as exc:
        raise LogFormatError(
            "EVTX no legible / Unreadable EVTX: " + str(exc)[:240] +
            ". Exporta el registro a JSON/CSV conservando EventData o "
            "divide el archivo / Export the log to JSON/CSV preserving "
            "EventData, or split the file."
        ) from exc
    warnings = list(result.warnings)
    events = _normalize_records(result.records, filename, warnings, evtx=True)
    if not events:
        detail = " ".join(warnings)[:600]
        raise LogFormatError(
            "EVTX sin registros decodificables con el lector acotado / "
            "No EVTX records could be decoded by the bounded reader. " +
            detail +
            " Exporta el registro a JSON/CSV conservando EventData / "
            "Export the log to JSON/CSV preserving EventData."
        )
    return ParseResult(events, warnings)


def _parse_linux_auth_events(content, filename, max_rows):
    warnings = []
    if content.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = content.decode("utf-16")
        except UnicodeError as exc:
            raise LogFormatError(
                "auth.log: UTF-16 no válido / invalid UTF-16.") from exc
    else:
        text = content.decode("utf-8-sig", errors="replace")
        if "\ufffd" in text:
            warnings.append(
                "auth.log: bytes no UTF-8 sustituidos al decodificar / "
                "non-UTF-8 bytes were replaced while decoding."
            )
    try:
        result = parse_linux_auth(text, max_records=max_rows)
    except ValueError as exc:
        raise LogFormatError(
            f"Demasiados registros / Too many records: {exc}") from exc
    warnings.extend(result.warnings)
    events = _normalize_records(result.records, filename, warnings)
    if not events:
        detail = " ".join(warnings)[:600]
        raise LogFormatError(
            "Sin registros sshd/sudo/su reconocidos en el archivo / "
            "No recognized sshd/sudo/su records in the file. " + detail
        )
    return ParseResult(events, warnings)


def parse_events_with_warnings(content: bytes, filename: str, *, max_bytes: int = MAX_BYTES, max_rows: int = MAX_ROWS) -> ParseResult:
    """Parse one upload; skipped records/lines are reported, not hidden."""
    if len(content) > max_bytes:
        raise LogFormatError(f"Archivo demasiado grande / File exceeds {max_bytes // 1024} KiB.")
    if not content:
        raise LogFormatError("Archivo vacío / Empty file.")
    basename = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    extension = basename.rsplit(".", 1)[-1] if "." in basename else ""
    if extension == "evtx" or content.startswith(b"ElfFile\x00"):
        return _parse_evtx_events(content, filename, max_rows)
    stripped = content.lstrip(b"\xef\xbb\xbf \t\r\n")
    if extension == "xml" or stripped.startswith(b"<?xml") or stripped.startswith(b"<Event"):
        try:
            records, warnings = parse_event_xml(content, max_rows)
        except LogFormatParseError as exc:
            raise LogFormatError(str(exc)) from exc
        events = _normalize_records(records, filename, warnings)
        if not events:
            raise LogFormatError("XML sin eventos utilizables / XML contains no usable events.")
        return ParseResult(events, warnings)
    if extension in {"cef", "leef", "tsv", "zeek"} or extension in {"log", "txt"} \
            or basename in {"auth", "secure", "auth.log", "secure.log"}:
        encoding = "utf-16" if content.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        try:
            sniff_text = content.decode(encoding, errors="replace")
        except UnicodeError:
            sniff_text = ""
        text_format = {"cef": "cef", "leef": "leef", "tsv": "zeek_tsv",
                       "zeek": "zeek_tsv"}.get(extension) or sniff_text_format(sniff_text)
        if text_format:
            parser = {"cef": parse_cef, "leef": parse_leef,
                      "zeek_tsv": parse_zeek_tsv}[text_format]
            try:
                records, warnings = parser(sniff_text, max_rows)
            except LogFormatParseError as exc:
                raise LogFormatError(str(exc)) from exc
            events = _normalize_records(records, filename, warnings)
            if not events:
                raise LogFormatError("Sin registros utilizables / No usable records.")
            return ParseResult(events, warnings)
        if extension in {"cef", "leef", "tsv", "zeek"}:
            raise LogFormatError(
                "Formato no reconocido en el archivo / Unrecognized format in file: "
                + extension)
        return _parse_linux_auth_events(content, filename, max_rows)
    try:
        encoding = "utf-16" if content.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        text = content.decode(encoding)
    except UnicodeError as exc:
        raise LogFormatError("Utiliza UTF-8 o UTF-16 con BOM / Use UTF-8 or UTF-16 with BOM.") from exc
    records: list[dict] = []

    def add(record: Any) -> None:
        if len(records) >= max_rows:
            raise LogFormatError(f"Demasiados registros / More than {max_rows:,} records; split the export.")
        if not isinstance(record, dict):
            raise LogFormatError(f"Registro {len(records) + 1}: se requiere objeto / An object is required.")
        records.append(record)

    try:
        if extension == "csv":
            try:
                dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t")
            except csv.Error:
                dialect = csv.excel
            reader = csv.DictReader(io.StringIO(text, newline=""), dialect=dialect)
            if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
                raise LogFormatError("CSV sin cabecera o con columnas duplicadas / Missing or duplicate CSV headers.")
            for row in reader:
                if None in row or any(value is None for value in row.values()):
                    raise LogFormatError(f"Fila CSV {reader.line_num}: número de columnas incorrecto / Incorrect column count.")
                add(row)
        elif extension in {"jsonl", "ndjson"}:
            for line_number, line in enumerate(text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    add(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise LogFormatError(f"JSONL línea {line_number}: {exc.msg}.") from exc
        elif extension == "json":
            data = json.loads(text)
            if isinstance(data, dict):
                for key in ("Events", "events", "records", "Records", "value"):
                    if key in data and isinstance(data[key], list):
                        data = data[key]
                        break
            if isinstance(data, list):
                for record in data:
                    add(record)
            else:
                add(data)
        else:
            raise LogFormatError(
                "Formato admitido: JSON, JSONL, NDJSON, CSV, EVTX, XML "
                "Sysmon/WEF, CEF, LEEF, Zeek, Suricata EVE o auth.log "
                "(.log/.txt) / Supported: JSON, JSONL, NDJSON, CSV, EVTX, "
                "Sysmon/WEF XML, CEF, LEEF, Zeek, Suricata EVE or "
                "auth.log (.log/.txt)."
            )
    except (json.JSONDecodeError, csv.Error, RecursionError) as exc:
        raise LogFormatError(f"Formato inválido / Invalid export: {str(exc)[:180]}") from exc
    if not records:
        raise LogFormatError("No hay registros / No records found.")
    warnings: list[str] = []
    detected: dict[str, int] = {}
    reshaped = []
    for row in records:
        transformed = transform_json_record(row)
        if transformed is None:
            reshaped.append(row)
        else:
            reshaped.append(transformed[0])
            detected[transformed[1]] = detected.get(transformed[1], 0) + 1
    labels = {"zeek": "Zeek JSON", "suricata_eve": "Suricata EVE JSON",
              "wef_json": "Windows Event Forwarding / Winlogbeat JSON"}
    for format_name, count in sorted(detected.items()):
        warnings.append(
            f"Formato detectado: {labels[format_name]} ({count} registro(s)); "
            "campos de red/hash normalizados, sin telemetría de host que el "
            "formato no traiga / Detected format: "
            f"{labels[format_name]} ({count} record(s)); network/hash fields "
            "normalized, without host telemetry the format does not carry.")
    return ParseResult(
        [normalize_event(row, index, filename) for index, row in enumerate(reshaped, 1)],
        warnings,
    )


def parse_events(content: bytes, filename: str, *, max_bytes: int = MAX_BYTES, max_rows: int = MAX_ROWS) -> list[dict]:
    return parse_events_with_warnings(
        content, filename, max_bytes=max_bytes, max_rows=max_rows).events
