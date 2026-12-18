"""Findings, minimized exports and run statistics."""
from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import datetime, timezone

from hunter_common import make_bundle, utc_now
from .correlation import chain_evidence, correlate, ssh_brute_force, ssh_evidence
from .indicators import Indicator, match_indicators
from .powershell import decoded_powershell_evidence
from .privacy import evidence_event, safe_text
from .tlp import bundle_metadata, normalize_tlp
from .rules import CORRELATION_RULE, EVENT_RULES, POWERSHELL_IMAGES, RULES, SSH_BRUTE_FORCE_RULE, basename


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


def _fingerprint(event: dict) -> str:
    return hashlib.sha256(
        json.dumps(
            {key: value for key, value in event.items() if key != "raw"},
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()


def analyze(events: list[dict], indicators: list[Indicator], enabled_rules: list[str] | None = None, *, status: dict | None = None) -> list[dict]:
    enabled = set(enabled_rules) if enabled_rules is not None else {rule.id for rule in RULES}
    lookup = set(indicators)
    findings: list[dict] = []
    now = utc_now()
    used_bytes = 0
    limited = False
    scanned = 0
    decoded_cache: dict[int, list[dict]] = {}

    def decoded_for(event: dict) -> list[dict]:
        """Decoded -enc evidence for a PowerShell event, computed once.

        Attached to every finding the event produces (DH-001, DH-003, an
        IoC match, the DH-010 chain anchored on it) so the analyst sees
        the payload text wherever the event surfaces.  It is evidence
        only: never executed, never interpreted, never an entity value.
        """
        key = id(event)
        if key not in decoded_cache:
            if basename(event.get("image", "")) in POWERSHELL_IMAGES and event.get("command_line"):
                decoded_cache[key] = decoded_powershell_evidence(event["command_line"])
            else:
                decoded_cache[key] = []
        return decoded_cache[key]

    def append(event: dict, fingerprint: str, rule_id: str, title: str, title_en: str, severity: str, summary: str, kind: str, field: str, entities: list[str], attack: str = "", extra_evidence: dict | None = None) -> None:
        nonlocal used_bytes, limited
        token = f"{fingerprint}:{rule_id}:{field}:{','.join(entities)}"
        evidence = {"matched_field": field, "explanation": summary, "event": evidence_event(event), "attack_url": attack}
        decoded = decoded_for(event)
        if decoded:
            evidence["decoded_powershell"] = decoded
        if extra_evidence:
            evidence.update(extra_evidence)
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
            "evidence": evidence,
        }
        size = len(json.dumps(finding, ensure_ascii=False).encode("utf-8"))
        if len(findings) >= 5000 or used_bytes + size > 7 * 1024 * 1024:
            limited = True
            return
        findings.append(finding)
        used_bytes += size

    for event in events:
        fingerprint = _fingerprint(event)
        for indicator, field in match_indicators(event, lookup):
            summary = f"Coincidencia exacta / Exact {indicator.kind} match: {indicator.value}; field={field}. Verificar contexto / Verify context."
            append(event, fingerprint, "IOC", "Coincidencia exacta de indicador", "Exact indicator match", "medium", summary, "ioc_match", field, [indicator.value])
        for rule in EVENT_RULES:
            if rule.id in enabled:
                reason = rule.check(event)
                if reason:
                    if rule.id == "DH-001":
                        decoded = decoded_for(event)
                        if decoded and decoded[0]["status"] == "decoded":
                            reason += (
                                f" Decodificado como {decoded[0]['encoding']}, {decoded[0]['decoded_length']} caracteres"
                                f" (evidence.decoded_powershell) / Decoded as {decoded[0]['encoding']},"
                                f" {decoded[0]['decoded_length']} characters (evidence.decoded_powershell)."
                            )
                        elif decoded:
                            reason += (
                                f" No se pudo decodificar ({decoded[0].get('error', 'unknown')}); el flag se sigue reportando"
                                f" / Decoding failed ({decoded[0].get('error', 'unknown')}); the flag is still reported."
                            )
                    append(event, fingerprint, rule.id, rule.title_es, rule.title_en, rule.severity, reason, "hypothesis", reason.split(":", 1)[0], [], rule.attack_url)
        scanned += 1
        if limited:
            break

    if not limited and CORRELATION_RULE.id in enabled:
        for chain in correlate(events):
            anchor = chain["anchor"]
            connections = chain["connections"]
            first_moment, first = connections[0]
            delta = int((first_moment - chain["anchor_at"]).total_seconds())
            destinations: list[str] = []
            for _, connection in connections[:5]:
                for field in ("destination_ip", "destination_hostname", "query_name"):
                    value = str(connection.get(field, "")).strip()
                    if value and value not in destinations:
                        destinations.append(value)
            summary = (
                f"parent_image + image + conexión: {basename(anchor.get('parent_image', ''))} inicia "
                f"{basename(anchor.get('image', ''))} y ese intérprete conecta/resuelve "
                f"{len(connections)} vez/veces en {chain['window_minutes']} min en el mismo host "
                f"(primera a los {delta} s). Proximidad temporal, no atribución ni prueba de documento malicioso. / "
                f"{basename(anchor.get('parent_image', ''))} starts {basename(anchor.get('image', ''))} and that "
                f"interpreter connects/resolves {len(connections)} time(s) within {chain['window_minutes']} min on "
                f"the same host (first after {delta} s). Temporal proximity, not attribution or proof of a malicious document."
            )
            fingerprint = ":".join(
                [_fingerprint(anchor)] + [_fingerprint(connection) for _, connection in connections]
            )
            append(
                anchor, fingerprint, CORRELATION_RULE.id, CORRELATION_RULE.title_es,
                CORRELATION_RULE.title_en, CORRELATION_RULE.severity, summary, "hypothesis",
                "parent_image + image + destination_ip/destination_hostname/query_name",
                destinations, CORRELATION_RULE.attack_url,
                extra_evidence={"correlation": chain_evidence(chain)},
            )
            if limited:
                break

    if not limited and SSH_BRUTE_FORCE_RULE.id in enabled:
        for burst in ssh_brute_force(events):
            anchor = burst["anchor"]
            accepted = burst["accepted_after_count"] > 0
            summary = (
                f"source_ip + auth_outcome: {burst['attempts_in_window']} fallos SSH "
                f"desde {burst['source_ip']} contra {burst['host']} en "
                f"{burst['window_minutes']} min ({burst['distinct_user_count']} "
                f"usuario(s) objetivo; {burst['total_failed_attempts']} fallos en "
                f"total desde esa IP en el archivo)"
                + ("; aceptación posterior desde la misma IP" if accepted else "")
                + ". Patrón para revisar, no prueba de compromiso ni atribución. / "
                f"{burst['attempts_in_window']} SSH failures from "
                f"{burst['source_ip']} against {burst['host']} within "
                f"{burst['window_minutes']} min ({burst['distinct_user_count']} "
                f"target user(s); {burst['total_failed_attempts']} failures in "
                "total from that IP in the file)"
                + ("; later acceptance from the same IP" if accepted else "")
                + ". A pattern to review, not proof of compromise or attribution."
            )
            fingerprint = ":".join(
                [_fingerprint(event) for _moment, event in burst["window_events"][:50]]
                + [str(burst["attempts_in_window"]), burst["source_ip"]]
            )
            append(
                anchor, fingerprint, SSH_BRUTE_FORCE_RULE.id,
                SSH_BRUTE_FORCE_RULE.title_es, SSH_BRUTE_FORCE_RULE.title_en,
                "high" if accepted else SSH_BRUTE_FORCE_RULE.severity,
                summary, "hypothesis",
                "source_ip + auth_outcome + auth_timestamp",
                [burst["source_ip"]], SSH_BRUTE_FORCE_RULE.attack_url,
                extra_evidence={"ssh_brute_force": ssh_evidence(burst)},
            )
            if limited:
                break

    if status is not None:
        status.update(limited=limited, scanned_events=scanned, total_events=len(events))
    return findings


def results_bundle(findings: list[dict], indicators: list[Indicator] = (),
                   tlp: str | None = None) -> dict:
    bundle = make_bundle("DetectionHunter", findings, [{"type": item.kind, "value": item.value, "label": "DetectionHunter input indicator"} for item in indicators])
    if tlp is not None:
        bundle.update(bundle_metadata(normalize_tlp(tlp)))
    return bundle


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


def bundle_bytes(findings: list[dict], indicators: list[Indicator] = (),
                 tlp: str | None = None) -> bytes:
    return json.dumps(results_bundle(findings, indicators, tlp=tlp), ensure_ascii=False, indent=2).encode("utf-8")
