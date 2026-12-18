"""Exact indicator normalization and matching, without substring matches."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_INDICATORS = 2000
MAX_INDICATOR_TEXT = 256_000
HASH_RE = re.compile(r"(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\Z")
DOMAIN_RE = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
# Whole DNS labels/IP-like tokens are consumed, so example.com.evil cannot match example.com.
TOKEN_RE = re.compile(r"(?:hxxps?|https?)://[^\s<>\"']+|(?<![\w.-])[a-fA-F0-9]{64}(?![\w.-])|(?<![\w.-])[a-fA-F0-9]{40}(?![\w.-])|(?<![\w.-])[a-fA-F0-9]{32}(?![\w.-])|(?<![\w.:])\[?[0-9a-fA-F]*:[0-9a-fA-F:.%]+\]?(?![\w.:])|(?<![\w.-])[\w\-\u0080-\uffff]+(?:\.[\w\-\u0080-\uffff]+)+\.?(?![\w.-])", re.IGNORECASE)


@dataclass(frozen=True, order=True)
class Indicator:
    kind: str
    value: str


def undefang(value: str) -> str:
    return value.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("hxxps://", "https://").replace("hxxp://", "http://")


def normalize_indicator(value: str, expected_kind: str | None = None) -> Indicator | None:
    value = undefang(str(value).strip()).strip("\"'<>,;() ")
    if not value or len(value) > 2048:
        return None
    prefix = re.match(r"^(sha256|sha1|md5|domain|ip|ipv4|ipv6)\s*[:=]\s*(.+)$", value, re.I)
    if prefix:
        value = prefix.group(2).strip()
    if "://" in value:
        try:
            parsed = urlsplit(value)
            if parsed.scheme.casefold() not in {"http", "https"} or not parsed.hostname:
                return None
            value = parsed.hostname
        except ValueError:
            return None
    value = value.strip("[]").rstrip(".")
    try:
        address = ipaddress.ip_address(value)
        # Scoped addresses depend on a local interface and are not portable IoCs.
        if "%" in value:
            return None
        result = Indicator("ip", str(address))
    except ValueError:
        if HASH_RE.fullmatch(value):
            result = Indicator("hash", value.lower())
        else:
            try:
                domain = value.encode("idna").decode("ascii").lower()
            except UnicodeError:
                return None
            # Numeric IP-like strings must not be reinterpreted as domains.
            if not DOMAIN_RE.fullmatch(domain):
                return None
            result = Indicator("domain", domain)
    expected = {"ipv4": "ip", "ipv6": "ip", "sha256": "hash", "sha1": "hash", "md5": "hash",
                "hash_sha256": "hash", "hash_sha1": "hash", "hash_md5": "hash"}.get(expected_kind or "", expected_kind)
    return result if expected in {None, "", result.kind} else None


def extract_candidates(text: str) -> set[Indicator]:
    value = undefang(str(text))
    candidates: set[Indicator] = set()
    direct = normalize_indicator(value)
    if direct:
        candidates.add(direct)
    for token in TOKEN_RE.findall(value):
        candidate = normalize_indicator(token.rstrip(".!?;"))
        if candidate:
            candidates.add(candidate)
    return candidates


def parse_indicators(text: str, *, max_indicators: int = MAX_INDICATORS) -> tuple[list[Indicator], list[str]]:
    if len(text) > MAX_INDICATOR_TEXT:
        raise ValueError("Texto de indicadores demasiado grande / Indicator text exceeds 256,000 characters.")
    found: set[Indicator] = set()
    invalid: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        matches = extract_candidates(line)
        if not matches:
            invalid.append(f"{number}: {line[:100]}")
        found.update(matches)
        if len(found) > max_indicators:
            raise ValueError(f"Máximo {max_indicators} indicadores / Indicator limit exceeded.")
    return sorted(found), invalid


def indicators_from_bundle(bundle: dict) -> list[Indicator]:
    found: set[Indicator] = set()
    for entity in bundle.get("entities", []):
        if isinstance(entity, dict):
            indicator = normalize_indicator(entity.get("value", ""), entity.get("type"))
            if indicator:
                found.add(indicator)
    for finding in bundle.get("findings", []):
        if isinstance(finding, dict):
            for value in finding.get("entity_values", []):
                if isinstance(value, str):
                    found.update(extract_candidates(value))
    if len(found) > MAX_INDICATORS:
        raise ValueError(f"Máximo {MAX_INDICATORS} indicadores / Indicator limit exceeded.")
    return sorted(found)


MATCH_FIELDS = ("image", "parent_image", "command_line", "parent_command_line", "query_name", "destination_ip", "destination_hostname", "source_ip", "hashes", "target_object", "details", "service_image", "task_content", "url", "file_name", "signature", "message")


def match_indicators(event: dict, indicators: set[Indicator]) -> list[tuple[Indicator, str]]:
    matches: list[tuple[Indicator, str]] = []
    if not indicators:
        return matches
    for field in MATCH_FIELDS:
        for indicator in sorted(extract_candidates(event.get(field, "")) & indicators):
            matches.append((indicator, field))
    return matches
