"""Two deliberately simple temporal correlations.

DH-010: Office -> interpreter -> network.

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

DH-011 (at the end of this module) groups Linux sshd failures from one
source IP against one host; BSD/naive timestamps are compared only
relatively within their own basis, never promoted to absolute times.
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


SSH_WINDOW_MINUTES = 10
SSH_FAILURE_THRESHOLD = 10
SSH_ACCEPTED_LOOKAHEAD_MINUTES = 60
MAX_SSH_EVIDENCE_INDICES = 20
MAX_SSH_EVIDENCE_USERS = 10


def _auth_moment(event: dict) -> datetime | None:
    """Moment for DH-011, keeping naive and timezone bases separate.

    BSD/naive auth timestamps have no trustworthy absolute time, but
    their relative spacing inside one file is meaningful.  Callers
    group by ``auth_timestamp_basis`` so the two are never mixed.
    """
    value = str(event.get("auth_timestamp", ""))
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        return None
    basis = event.get("auth_timestamp_basis")
    if basis == "timezone":
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        return parsed.astimezone(timezone.utc)
    if basis == "naive":
        return parsed.replace(tzinfo=None) if parsed.tzinfo else parsed
    return None


def ssh_brute_force(events: list[dict]) -> list[dict]:
    """Return one burst record per (host, source IP, timestamp basis).

    A burst is the earliest 10-minute window holding at least
    ``SSH_FAILURE_THRESHOLD`` sshd ``Failed … for`` events.  Only those
    lines count as attempts: OpenSSH also logs ``Invalid user`` and
    maximum-attempts lines for the same try, so counting them would
    inflate the total.  They are reported as supporting evidence.
    """
    groups: dict[tuple[str, str, str], dict[str, list]] = {}
    for event in events:
        if event.get("auth_program") not in {"sshd", "sshd-session"}:
            continue
        host = _host(event)
        source_ip = str(event.get("source_ip", "")).strip()
        basis = str(event.get("auth_timestamp_basis", ""))
        moment = _auth_moment(event)
        if not host or not source_ip or moment is None:
            continue
        bucket = groups.setdefault(
            (host, source_ip, basis),
            {"failed": [], "supporting": [], "accepted": []},
        )
        outcome = event.get("auth_outcome")
        if outcome == "failed":
            bucket["failed"].append((moment, event))
        elif outcome in {"invalid_user", "max_attempts"}:
            bucket["supporting"].append((moment, event))
        elif outcome == "accepted":
            bucket["accepted"].append((moment, event))

    bursts: list[dict] = []
    window = timedelta(minutes=SSH_WINDOW_MINUTES)
    for (host, source_ip, basis), bucket in sorted(groups.items()):
        failed = sorted(bucket["failed"], key=lambda item: (item[0], item[1]["index"]))
        if len(failed) < SSH_FAILURE_THRESHOLD:
            continue
        chosen: list[tuple[datetime, dict]] | None = None
        right = 0
        for left in range(len(failed)):
            right = max(right, left)
            while right < len(failed) and failed[right][0] - failed[left][0] <= window:
                right += 1
            if right - left >= SSH_FAILURE_THRESHOLD:
                chosen = failed[left:right]
                break
        if not chosen:
            continue
        start, end = chosen[0][0], chosen[-1][0]
        # "Invalid user" is logged just before its "Failed" line, so
        # supporting lines get a small lead-in before the window.
        supporting = [
            item for item in bucket["supporting"]
            if start - timedelta(minutes=1) <= item[0] <= end
        ]
        accepted_after = [
            item for item in bucket["accepted"]
            if start <= item[0] <= end + timedelta(minutes=SSH_ACCEPTED_LOOKAHEAD_MINUTES)
        ]
        users: dict[str, int] = {}
        methods: dict[str, int] = {}
        for _moment, event in chosen:
            user = str(event.get("user", "")).strip()
            if user:
                users[user] = users.get(user, 0) + 1
            method = str(event.get("auth_method", "")).strip()
            if method:
                methods[method] = methods.get(method, 0) + 1
        bursts.append({
            "host": chosen[0][1].get("computer", ""),
            "source_ip": source_ip,
            "timestamp_basis": basis,
            "window_minutes": SSH_WINDOW_MINUTES,
            "threshold": SSH_FAILURE_THRESHOLD,
            "attempts_in_window": len(chosen),
            "total_failed_attempts": len(failed),
            "anchor": chosen[0][1],
            "window_events": chosen,
            "distinct_user_count": len(users),
            "users": [
                {"user": user, "attempts": count}
                for user, count in sorted(users.items(), key=lambda item: (-item[1], item[0]))
            ][:MAX_SSH_EVIDENCE_USERS],
            "methods": dict(sorted(methods.items())),
            "supporting_invalid_or_max": len(supporting),
            "accepted_after_count": len(accepted_after),
            "accepted_after_indices": [
                event["index"] for _moment, event in accepted_after[:MAX_SSH_EVIDENCE_INDICES]
            ],
        })
    return bursts


def _ssh_time_text(event: dict, basis: str) -> str:
    if basis == "timezone":
        moment = _auth_moment(event)
        return moment.isoformat().replace("+00:00", "Z") if moment else ""
    # Never present the placeholder-year naive value as an absolute
    # date: BSD text when available, otherwise the naive ISO value
    # explicitly labelled by ``timestamp_basis`` in the evidence.
    return str(event.get("auth_timestamp_text") or event.get("auth_timestamp", ""))


def ssh_evidence(burst: dict) -> dict:
    """Minimized, bounded evidence for one DH-011 burst."""
    chosen = burst["window_events"]
    basis = burst["timestamp_basis"]
    return {
        "source_ip": burst["source_ip"],
        "host": burst["host"],
        "window_minutes": burst["window_minutes"],
        "threshold": burst["threshold"],
        "attempts_in_window": burst["attempts_in_window"],
        "total_failed_attempts_from_source": burst["total_failed_attempts"],
        "distinct_target_user_count": burst["distinct_user_count"],
        "target_users_shown": burst["users"],
        "methods": burst["methods"],
        "supporting_invalid_user_or_max_attempts_lines": burst["supporting_invalid_or_max"],
        "accepted_after_failures": burst["accepted_after_count"] > 0,
        "accepted_after_count": burst["accepted_after_count"],
        "accepted_after_event_indices": burst["accepted_after_indices"],
        "first_attempt_at": _ssh_time_text(chosen[0][1], basis),
        "last_attempt_at": _ssh_time_text(chosen[-1][1], basis),
        "timestamp_basis": basis,
        "event_indices": [event["index"] for _moment, event in chosen[:MAX_SSH_EVIDENCE_INDICES]],
        "event_indices_shown": min(len(chosen), MAX_SSH_EVIDENCE_INDICES),
        "scope": (
            "Failed-login pattern only; it does not prove compromise or "
            "attribute the source IP to an actor. NAT, scanners and "
            "misconfigured clients can produce the same pattern. / Solo "
            "un patrón de fallos de autenticación; no demuestra un "
            "compromiso ni atribuye la IP de origen a un actor. NAT, "
            "escáneres y clientes mal configurados pueden producir el "
            "mismo patrón."
        ),
    }
