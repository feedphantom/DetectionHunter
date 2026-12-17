"""Bounded parsers and normalization. No event content is ever executed."""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any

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
    "protocol": ("Protocol", "network.protocol"),
}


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
    return event


def parse_events(content: bytes, filename: str, *, max_bytes: int = MAX_BYTES, max_rows: int = MAX_ROWS) -> list[dict]:
    if len(content) > max_bytes:
        raise LogFormatError(f"Archivo demasiado grande / File exceeds {max_bytes // 1024} KiB.")
    if not content:
        raise LogFormatError("Archivo vacío / Empty file.")
    try:
        encoding = "utf-16" if content.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        text = content.decode(encoding)
    except UnicodeError as exc:
        raise LogFormatError("Utiliza UTF-8 o UTF-16 con BOM / Use UTF-8 or UTF-16 with BOM.") from exc
    extension = filename.rsplit(".", 1)[-1].lower()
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
            raise LogFormatError("Formato admitido: JSON, JSONL, NDJSON o CSV / Supported: JSON, JSONL, NDJSON or CSV.")
    except (json.JSONDecodeError, csv.Error, RecursionError) as exc:
        raise LogFormatError(f"Formato inválido / Invalid export: {str(exc)[:180]}") from exc
    if not records:
        raise LogFormatError("No hay registros / No records found.")
    return [normalize_event(row, index, filename) for index, row in enumerate(records, 1)]
