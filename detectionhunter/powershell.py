"""Local, bounded decoding of PowerShell ``-EncodedCommand`` payloads.

The payload is treated strictly as text evidence: it is Base64-decoded and
interpreted as UTF-16LE (the encoding PowerShell itself uses for
``-EncodedCommand``), with a UTF-8 fallback for payloads produced by other
tools.  Nothing is executed, no network access happens, and every result is
size-bounded and passed through the same secret redaction as other evidence.

Decoding can fail (invalid Base64, binary/non-text bytes, oversized input).
Failure is reported in the evidence instead of raising, because the encoded
flag itself is still the finding; a failed decode proves nothing about the
payload's intent.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re

from .privacy import safe_text

# PowerShell accepts any unambiguous prefix of -EncodedCommand, the value
# separated by whitespace, ':' or '=', and optionally quoted.  The payload
# must look like Base64 (standard or URL-safe alphabet).  Payloads shorter
# than 16 characters are not treated as encoded commands, matching the
# long-standing DH-001 threshold, so short flags such as ``-e`` followed by
# an unrelated short token do not fire.
ENCODED_ARGUMENT = re.compile(
    r"(?i)(?:^|\s)([-/]"
    r"(?:e|ec|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|"
    r"encodedcomm|encodedcomma|encodedcomman|encodedcommand))"
    r"(?:\s+|[:=]\s*)[\"']?([A-Za-z0-9+/=_-]{16,})[\"']?(?=\s|$|[\"'])"
)

MAX_ENCODED_CHARS = 16_384
MAX_DECODED_CHARS = 4_000
MAX_PAYLOADS = 5
MAX_NESTING_DEPTH = 2


def extract_encoded_arguments(command_line: str) -> list[dict]:
    """Return ``[{flag, payload}, ...]`` for each encoded-command argument."""
    if not isinstance(command_line, str):
        return []
    return [
        {"flag": match.group(1).casefold(), "payload": match.group(2)}
        for match in ENCODED_ARGUMENT.finditer(command_line)
    ]


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for char in text if char.isprintable() or char in "\r\n\t")
    return printable / len(text)


def _decode_bytes(raw: bytes) -> tuple[str, str] | None:
    """Interpret decoded bytes as text, or return ``None`` if not text-like.

    PowerShell encodes UTF-16LE, which for typical scripts has a NUL after
    most ASCII characters; that shape is preferred when present.  Otherwise
    strict UTF-8 is tried, then UTF-16LE, each requiring mostly printable
    output so binary payloads are reported as failures rather than dumped
    as gibberish evidence.
    """
    if len(raw) >= 2 and len(raw) % 2 == 0:
        nul_ratio = raw[1::2].count(0) / (len(raw) // 2)
        if nul_ratio >= 0.3:
            try:
                text = raw.decode("utf-16-le")
            except UnicodeDecodeError:
                text = ""
            if text and _printable_ratio(text) >= 0.85:
                return text, "utf-16le"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = ""
    if text and "\x00" not in text and _printable_ratio(text) >= 0.85:
        return text, "utf-8"
    if len(raw) >= 2 and len(raw) % 2 == 0:
        try:
            text = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            text = ""
        if text and _printable_ratio(text) >= 0.85:
            return text, "utf-16le"
    return None


def decode_payload(payload: str, *, depth: int = 0) -> dict:
    """Decode one Base64 payload into bounded, redacted evidence.

    The returned dict always describes the attempt (``status`` is
    ``decoded`` or ``failed``); it never contains the raw payload itself,
    only its length and SHA-256, because the command line in the finding
    evidence already carries the (truncated) original.
    """
    evidence: dict = {
        "status": "failed",
        "encoded_length": len(payload),
        "encoded_sha256": hashlib.sha256(payload.encode("ascii", "replace")).hexdigest(),
        "executed": False,
    }
    if len(payload) > MAX_ENCODED_CHARS:
        evidence["error"] = f"encoded payload exceeds {MAX_ENCODED_CHARS} characters; not decoded"
        return evidence
    normalized = payload.translate(str.maketrans("-_", "+/"))
    padding_repaired = False
    remainder = len(normalized) % 4
    if remainder == 1:
        evidence["error"] = "invalid Base64 length"
        return evidence
    if remainder:
        normalized += "=" * (4 - remainder)
        padding_repaired = True
    try:
        raw = base64.b64decode(normalized, validate=True)
    except (binascii.Error, ValueError):
        evidence["error"] = "invalid Base64"
        return evidence
    evidence["decoded_bytes"] = len(raw)
    evidence["decoded_sha256"] = hashlib.sha256(raw).hexdigest()
    if padding_repaired:
        evidence["padding_repaired"] = True
    decoded = _decode_bytes(raw)
    if decoded is None:
        evidence["error"] = "decoded bytes are not UTF-16LE/UTF-8 text"
        return evidence
    text, encoding = decoded
    evidence.update(
        status="decoded",
        encoding=encoding,
        decoded_length=len(text),
        truncated=len(text) > MAX_DECODED_CHARS,
        # Control characters other than tab/newline have no place in
        # evidence; known secret patterns are redacted by safe_text.
        decoded_text=safe_text(
            "".join(char for char in text if char.isprintable() or char in "\r\n\t"),
            MAX_DECODED_CHARS,
        ),
    )
    if depth < MAX_NESTING_DEPTH:
        nested = [
            decode_payload(item["payload"], depth=depth + 1)
            for item in extract_encoded_arguments(text)[:MAX_PAYLOADS]
        ]
        if nested:
            evidence["nested"] = nested
    return evidence


def decoded_powershell_evidence(command_line: str) -> list[dict]:
    """Evidence for every encoded-command argument in a command line."""
    return [
        {"flag": item["flag"], **decode_payload(item["payload"])}
        for item in extract_encoded_arguments(command_line)[:MAX_PAYLOADS]
    ]
