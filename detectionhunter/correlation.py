"""One deliberately simple temporal correlation: Office -> interpreter -> network.

A chain fires when, on the *same* host and within a fixed window:

1. an Office application starts an interpreter/execution utility
   (the DH-003 parent-child pattern, Sysmon 1 / Security 4688), and
2. that same interpreter image then makes a network connection or DNS
   query (Sysmon 3 / 22).

Precision guards, all required: identical non-empty ``Computer``,
timezone-qualified timestamps on both events, the connection at or after
the process creation and no more than ``WINDOW_MINUTES`` later, the same
interpreter image basename, and equal ProcessGuid/ProcessId whenever both
events carry them.  Anything weaker is left to the single-event rules;
this module never guesses across hosts, naive timestamps or child
processes, and a chain is a lead to review, not proof of a malicious
document or of attribution.
"""
from __future__ import annotations

import bisect
from datetime import datetime, timedelta, timezone

from .privacy import evidence_event
from .rules import INTERPRETER_IMAGES, OFFICE_IMAGES, basename, event_is, process

WINDOW_MINUTES = 10
MAX_CHAIN_CONNECTIONS = 5


def parse_timestamp(value: str) -> datetime | None:
    """Only timezone-qualified ISO timestamps can anchor a time window."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _host(event: dict) -> str:
    return str(event.get("computer", "")).strip().casefold()


def is_office_interpreter_start(event: dict) -> bool:
    return (
        process(event)
        and basename(event.get("parent_image", "")) in OFFICE_IMAGES
        and basename(event.get("image", "")) in INTERPRETER_IMAGES
    )


def is_connection(event: dict) -> bool:
    if event_is(event, (3,)) and (event.get("destination_ip") or event.get("destination_hostname")):
        return True
    return bool(event_is(event, (22,)) and event.get("query_name"))


def _same_process(anchor: dict, connection: dict) -> bool:
    if basename(anchor.get("image", "")) != basename(connection.get("image", "")):
        return False
    for field in ("process_guid", "process_id"):
        left = str(anchor.get(field, "")).strip().casefold()
        right = str(connection.get(field, "")).strip().casefold()
        if left and right and left != right:
            return False
    return True


def _identity_basis(anchor: dict, connection: dict) -> str:
    if anchor.get("process_guid") and connection.get("process_guid"):
        return "process_guid"
    if anchor.get("process_id") and connection.get("process_id"):
        return "process_id"
    return "image_only"


def correlate(events: list[dict]) -> list[dict]:
    """Return chain records: ``{anchor, connections, window_minutes}``.

    One record per Office -> interpreter start that is followed by at
    least one matching connection; ``connections`` holds every matching
    connection in the window, earliest first.  Callers bound how many are
    copied into evidence.
    """
    grouped: dict[tuple[str, str], list[tuple[datetime, dict]]] = {}
    for event in events:
        if not is_connection(event):
            continue
        host = _host(event)
        moment = parse_timestamp(event.get("timestamp", ""))
        if not host or moment is None:
            continue
        key = (host, basename(event.get("image", "")))
        grouped.setdefault(key, []).append((moment, event))
    for entries in grouped.values():
        entries.sort(key=lambda item: item[0])
    times = {key: [moment for moment, _ in entries] for key, entries in grouped.items()}

    chains: list[dict] = []
    seen_anchors: set[int] = set()
    for event in events:
        if id(event) in seen_anchors or not is_office_interpreter_start(event):
            continue
        seen_anchors.add(id(event))
        host = _host(event)
        start = parse_timestamp(event.get("timestamp", ""))
        if not host or start is None:
            continue
        key = (host, basename(event.get("image", "")))
        entries = grouped.get(key, [])
        if not entries:
            continue
        low = bisect.bisect_left(times[key], start)
        high = bisect.bisect_right(times[key], start + timedelta(minutes=WINDOW_MINUTES))
        matches = [
            (moment, connection)
            for moment, connection in entries[low:high]
            if _same_process(event, connection)
        ]
        if matches:
            chains.append(
                {
                    "anchor": event,
                    "anchor_at": start,
                    "connections": matches,
                    "window_minutes": WINDOW_MINUTES,
                }
            )
    return chains


def chain_evidence(chain: dict) -> dict:
    """Minimized, bounded evidence for one correlated chain."""
    anchor = chain["anchor"]
    start: datetime = chain["anchor_at"]
    connections = chain["connections"]
    shown = connections[:MAX_CHAIN_CONNECTIONS]
    return {
        "window_minutes": chain["window_minutes"],
        "connection_count": len(connections),
        "connections_shown": len(shown),
        "identity_basis": _identity_basis(anchor, connections[0][1]),
        "chain": [
            {
                "role": "office_starts_interpreter",
                "event_index": anchor["index"],
                "event": evidence_event(anchor),
            },
            *(
                {
                    "role": "dns_query" if connection.get("event_id") == 22 else "network_connection",
                    "event_index": connection["index"],
                    "seconds_after_start": int((moment - start).total_seconds()),
                    "event": evidence_event(connection),
                }
                for moment, connection in shown
            ),
        ],
        "scope": (
            "Same-host temporal proximity only; it does not prove the document, "
            "the connection or any actor is malicious. / Solo proximidad temporal "
            "en el mismo host; no demuestra que el documento, la conexión o un "
            "actor sean maliciosos."
        ),
    }
