"""Bounded parser for Linux ``auth.log`` / ``secure`` syslog text.

Only ``sshd`` (including ``sshd-session``), ``sudo`` and ``su`` records
are normalized into the shared event model; every other program is
counted and skipped with a warning.  Log text is data only: commands
recorded by sudo are kept as text evidence and never executed.

Timestamps are handled honestly:

* ISO timestamps with a time zone are normalized to UTC.
* ISO timestamps without a zone and classic BSD syslog timestamps
  (``Jan 15 10:04:05``, no year, no zone) are *not* promoted to an
  absolute UTC time.  They keep a naive relative timestamp
  (``auth_timestamp``) that the DH-011 correlation may compare only
  against other naive timestamps from the same file, so a window
  length stays meaningful without inventing a year or a zone.  BSD
  year rollover (December followed by January) is tracked in file
  order with a placeholder leap year.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

MAX_LINE_CHARS = 8_192
MAX_USER_CHARS = 128

_MONTHS = {name: index + 1 for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"))}

# ISO-8601 (rsyslog default) or BSD syslog prefix, then host and program.
_LINE_RE = re.compile(
    r"^(?:"
    r"(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)"
    r"|(?P<bsd>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r")\s+(?P<host>\S+)\s+(?P<program>[A-Za-z0-9_.\-]+)"
    r"(?:\[\d+\])?:\s?(?P<message>.*)$"
)

_USER = r"(?P<user>[^\s:;]{1,128})"
_IP = r"(?P<ip>[0-9A-Fa-f:.]{2,45})"
_SSHD_PATTERNS = (
    ("failed", re.compile(
        r"^Failed (?P<method>password|publickey|keyboard-interactive(?:/pam)?|"
        r"hostbased|gssapi-with-mic) for (?:invalid user )?" + _USER +
        r" from " + _IP + r" port (?P<port>\d{1,5})\b")),
    ("accepted", re.compile(
        r"^Accepted (?P<method>password|publickey|keyboard-interactive(?:/pam)?|"
        r"hostbased|gssapi-with-mic) for " + _USER +
        r" from " + _IP + r" port (?P<port>\d{1,5})\b")),
    ("invalid_user", re.compile(
        r"^Invalid user " + _USER + r" from " + _IP +
        r"(?: port (?P<port>\d{1,5}))?\b")),
    ("max_attempts", re.compile(
        r"^(?:error: )?maximum authentication attempts exceeded for "
        r"(?:invalid user )?" + _USER + r" from " + _IP +
        r" port (?P<port>\d{1,5})\b")),
    ("auth_failure", re.compile(
        r"^pam_unix\(sshd:auth\): authentication failure;(?P<rest>.*)$")),
)
_SUDO_COMMAND_RE = re.compile(
    r"^(?P<user>[^\s:;]{1,128})\s*:\s*(?P<note>[^;]*?)\s*;\s*"
    r"(?:TTY=(?P<tty>[^;]*?)\s*;\s*)?(?:PWD=(?P<pwd>[^;]*?)\s*;\s*)?"
    r"USER=(?P<target>[^;]*?)\s*;\s*COMMAND=(?P<command>.*)$"
)
_PAM_RE = re.compile(
    r"^pam_unix\((?P<service>sudo|su)(?:-l)?:(?P<phase>auth|session)\):\s*"
    r"(?P<what>authentication failure|session opened for user \S+.*|"
    r"session closed for user \S+.*);?(?P<rest>.*)$"
)
_SU_PATTERNS = (
    ("su_failure", re.compile(
        r"^FAILED SU \(to (?P<target>[^\s)]+)\) (?P<user>[^\s]+) on (?P<tty>\S+)")),
    ("su_success", re.compile(
        r"^(?:Successful su for (?P<target>[^\s]+) by (?P<user>[^\s]+)|"
        r"\(to (?P<target2>[^\s)]+)\) (?P<user2>[^\s]+) on (?P<tty>\S+))")),
)


@dataclass
class LinuxAuthResult:
    records: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    lines_seen: int = 0
    lines_skipped: int = 0


def _clean_user(value: str) -> str:
    user = value.strip().strip("'\"")
    user = "".join(char for char in user if ord(char) >= 0x20)
    return user[:MAX_USER_CHARS]


def _clean_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        return ""


def _pam_fields(rest: str) -> dict[str, str]:
    fields = {}
    for key in ("logname", "uid", "euid", "tty", "ruser", "rhost", "user"):
        match = re.search(rf"\b{key}=(\S*)", rest or "")
        if match:
            fields[key] = match.group(1)
    return fields


def _record(host: str, program: str, outcome: str, **extra) -> dict:
    record = {
        "Computer": host,
        "ProviderName": program,
        "Channel": "auth.log",
        "auth_program": program,
        "auth_outcome": outcome,
    }
    record.update({key: value for key, value in extra.items() if value not in (None, "")})
    return record


def _parse_sshd(host: str, program: str, message: str) -> dict | None:
    for outcome, pattern in _SSHD_PATTERNS:
        match = pattern.match(message)
        if not match:
            continue
        groups = match.groupdict()
        if outcome == "auth_failure":
            fields = _pam_fields(groups.get("rest", ""))
            return _record(
                host, program, outcome,
                User=_clean_user(fields.get("user", "")),
                SourceIp=_clean_ip(fields.get("rhost", "")),
            )
        return _record(
            host, program, outcome,
            User=_clean_user(groups.get("user", "")),
            SourceIp=_clean_ip(groups.get("ip", "")),
            SourcePort=groups.get("port") or "",
            auth_method=groups.get("method") or "",
            invalid_user="invalid user" in message.split(" from ")[0],
        )
    return None


def _parse_sudo(host: str, program: str, message: str) -> dict | None:
    pam = _PAM_RE.match(message)
    if pam and pam.group("service") == "sudo":
        fields = _pam_fields(pam.group("rest"))
        what = pam.group("what")
        outcome = ("auth_failure" if what.startswith("authentication")
                   else "session_opened" if "opened" in what else "session_closed")
        target = re.search(r"for user (\S+)", what)
        return _record(
            host, program, outcome,
            User=_clean_user(fields.get("user", "") or (target.group(1) if target else "")),
            auth_actor=_clean_user(fields.get("logname", "")),
        )
    command = _SUDO_COMMAND_RE.match(message)
    if command:
        note = (command.group("note") or "").strip()
        if note.startswith(("TTY=", "PWD=")):
            note = ""  # the regex folded the first field into the note
        denied = bool(re.search(
            r"not allowed|incorrect password|not in the sudoers|"
            r"user NOT in sudoers", note, re.IGNORECASE))
        return _record(
            host, program, "sudo_denied" if denied else "sudo_command",
            User=_clean_user(command.group("target") or ""),
            auth_actor=_clean_user(command.group("user") or ""),
            CommandLine=(command.group("command") or "").strip(),
            auth_note=note,
        )
    return None


def _parse_su(host: str, program: str, message: str) -> dict | None:
    pam = _PAM_RE.match(message)
    if pam and pam.group("service") == "su":
        fields = _pam_fields(pam.group("rest"))
        what = pam.group("what")
        outcome = ("auth_failure" if what.startswith("authentication")
                   else "session_opened" if "opened" in what else "session_closed")
        target = re.search(r"for user (\S+)", what)
        return _record(
            host, program, outcome,
            User=_clean_user(fields.get("user", "") or (target.group(1) if target else "")),
            auth_actor=_clean_user(fields.get("logname", "")),
        )
    for outcome, pattern in _SU_PATTERNS:
        match = pattern.match(message)
        if match:
            groups = match.groupdict()
            return _record(
                host, program, outcome,
                User=_clean_user(groups.get("target") or groups.get("target2") or ""),
                auth_actor=_clean_user(groups.get("user") or groups.get("user2") or ""),
            )
    return None


_PARSERS = {
    "sshd": _parse_sshd,
    "sshd-session": _parse_sshd,
    "sudo": _parse_sudo,
    "su": _parse_su,
}


def parse_linux_auth(text: str, *, max_records: int) -> LinuxAuthResult:
    """Parse auth.log text; unrecognized lines become warnings.

    Raises ``ValueError`` only when the record limit is exceeded.
    """
    result = LinuxAuthResult()
    skipped_programs: dict[str, int] = {}
    malformed = 0
    unrecognized_auth = 0
    oversized = 0
    # BSD timestamps carry no year: track December -> January rollover
    # in file order against a placeholder leap year (2004).
    bsd_year = 2004
    previous_bsd_month: int | None = None
    for line in text.splitlines():
        if not line.strip():
            continue
        result.lines_seen += 1
        if len(line) > MAX_LINE_CHARS:
            oversized += 1
            result.lines_skipped += 1
            continue
        match = _LINE_RE.match(line)
        if not match:
            malformed += 1
            result.lines_skipped += 1
            continue
        program = match.group("program")
        parser = _PARSERS.get(program)
        if parser is None:
            skipped_programs[program] = skipped_programs.get(program, 0) + 1
            result.lines_skipped += 1
            continue
        record = parser(match.group("host"), program, match.group("message"))
        if record is None:
            unrecognized_auth += 1
            result.lines_skipped += 1
            continue
        iso = match.group("iso")
        if iso:
            normalized = iso.replace(" ", "T", 1)
            try:
                moment = datetime.fromisoformat(normalized.replace("Z", "+00:00"))
            except ValueError:
                malformed += 1
                result.lines_skipped += 1
                continue
            if moment.tzinfo is not None and moment.utcoffset() is not None:
                record["Timestamp"] = moment.astimezone(timezone.utc).isoformat()
                record["auth_timestamp"] = record["Timestamp"]
                record["auth_timestamp_basis"] = "timezone"
            else:
                record["auth_timestamp"] = moment.isoformat()
                record["auth_timestamp_basis"] = "naive"
        else:
            bsd = match.group("bsd")
            month = _MONTHS.get(bsd[:3])
            if month is None:
                malformed += 1
                result.lines_skipped += 1
                continue
            if previous_bsd_month == 12 and month == 1:
                bsd_year += 1
            previous_bsd_month = month
            try:
                day = int(bsd[4:6])
                hour, minute, second = (int(part) for part in bsd[7:15].split(":"))
                moment = datetime(bsd_year, month, day, hour, minute, second)
            except ValueError:
                malformed += 1
                result.lines_skipped += 1
                continue
            record["auth_timestamp"] = moment.isoformat()
            record["auth_timestamp_basis"] = "naive"
            record["auth_timestamp_text"] = bsd
        if len(result.records) >= max_records:
            raise ValueError(f"more than {max_records:,} records; split the export")
        result.records.append(record)
    if skipped_programs:
        total = sum(skipped_programs.values())
        names = ", ".join(sorted(skipped_programs)[:8])
        result.warnings.append(
            f"auth.log: {total} línea(s) de otros programas omitidas ({names}); "
            f"solo se normalizan sshd/sudo/su / {total} line(s) from other "
            f"programs skipped ({names}); only sshd/sudo/su are normalized."
        )
    if unrecognized_auth:
        result.warnings.append(
            f"auth.log: {unrecognized_auth} línea(s) sshd/sudo/su no "
            "reconocidas, omitidas / unrecognized sshd/sudo/su line(s) skipped."
        )
    if malformed:
        result.warnings.append(
            f"auth.log: {malformed} línea(s) sin formato syslog reconocido, "
            "omitidas / line(s) without a recognized syslog format skipped."
        )
    if oversized:
        result.warnings.append(
            f"auth.log: {oversized} línea(s) de más de {MAX_LINE_CHARS:,} "
            "caracteres omitidas / oversized line(s) skipped."
        )
    return result
