"""Findings, minimized exports and run statistics."""
from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import datetime, timezone

from hunter_common import make_bundle, utc_now
from .indicators import Indicator, match_indicators
from .privacy import evidence_event, safe_text
from .rules import RULES


def export_timestamp(value: str) -> str:
    """Only timezone-qualified ISO timestamps can cross the suite contract."""
    if not value:
        return ""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return ""
        return parsed.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return ""


def analyze(events: list[dict], indicators: list[Indicator], enabled_rules: list[str] | None = None, *, status: dict | None = None) -> list[dict]:
    enabled = set(enabled_rules) if enabled_rules is not None else {rule.id for rule in RULES}
    lookup = set(indicators)
    findings: list[dict] = []
    now = utc_now()
    used_bytes = 0
    limited = False
    scanned = 0
    for event in events:
        fingerprint = hashlib.sha256(json.dumps({key: value for key, value in event.items() if key != "raw"}, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        def append(rule_id: str, title: str, title_en: str, severity: str, summary: str, kind: str, field: str, entities: list[str], attack: str = "") -> None:
            nonlocal used_bytes, limited
            token = f"{fingerprint}:{rule_id}:{field}:{','.join(entities)}"
            finding = {
                "id": "dh-" + hashlib.sha256(token.encode()).hexdigest()[:20],
                "title": title, "title_en": title_en,
                "summary": summary, "severity": severity, "kind": kind,
                "source": "DetectionHunter", "source_url": "",
                "observed_at": now, "event_at": export_timestamp(event.get("timestamp", "")),
                "entity_values": entities, "rule_id": rule_id,
                "computer": safe_text(event.get("computer", ""), 256),
                "event_id": event.get("event_id"), "event_index": event["index"],
                "source_file": safe_text(event["source_file"], 128),
                "evidence": {"matched_field": field, "explanation": summary, "event": evidence_event(event), "attack_url": attack},
            }
            size = len(json.dumps(finding, ensure_ascii=False).encode("utf-8"))
            if len(findings) >= 5000 or used_bytes + size > 7 * 1024 * 1024:
                limited = True
                return
            findings.append(finding)
            used_bytes += size

        for indicator, field in match_indicators(event, lookup):
            summary = f"Coincidencia exacta / Exact {indicator.kind} match: {indicator.value}; field={field}. Verificar contexto / Verify context."
            append("IOC", "Coincidencia exacta de indicador", "Exact indicator match", "medium", summary, "ioc_match", field, [indicator.value])
        for rule in RULES:
            if rule.id in enabled:
                reason = rule.check(event)
                if reason:
                    append(rule.id, rule.title_es, rule.title_en, rule.severity, reason, "hypothesis", reason.split(":", 1)[0], [], rule.attack_url)
        scanned += 1
        if limited:
            break
    if status is not None:
        status.update(limited=limited, scanned_events=scanned, total_events=len(events))
    return findings


def results_bundle(findings: list[dict], indicators: list[Indicator] = ()) -> dict:
    return make_bundle("DetectionHunter", findings, [{"type": item.kind, "value": item.value, "label": "DetectionHunter input indicator"} for item in indicators])


def findings_csv(findings: list[dict]) -> bytes:
    output = io.StringIO(newline="")
    columns = ("id", "title", "severity", "kind", "rule_id", "event_at", "computer", "event_id", "event_index", "source_file", "entity_values", "summary", "matched_field")
    writer = csv.DictWriter(output, fieldnames=columns)
    writer.writeheader()
    for finding in findings:
        row = {key: finding.get(key, "") for key in columns}
        row["entity_values"] = "; ".join(finding.get("entity_values", []))
        row["matched_field"] = finding.get("evidence", {}).get("matched_field", "")
        # Spreadsheet formula injection is possible even in filenames or hostnames.
        row = {key: ("'" + str(value) if str(value).lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else value) for key, value in row.items()}
        writer.writerow(row)
    return output.getvalue().encode("utf-8-sig")


def bundle_bytes(findings: list[dict], indicators: list[Indicator] = ()) -> bytes:
    return json.dumps(results_bundle(findings, indicators), ensure_ascii=False, indent=2).encode("utf-8")
