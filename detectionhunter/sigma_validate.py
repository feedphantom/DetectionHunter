"""Local Sigma schema validation, example-event testing and coverage.

DetectionHunter generates experimental Sigma drafts (see
:mod:`detectionhunter.sigma`); this module checks them before export:

* **Schema** — a dependency-free check mirroring the SigmaHQ rule
  specification's required fields and value domains (``title``,
  ``logsource`` and ``detection`` with a ``condition`` are mandatory;
  ``status``/``level`` enums; UUID ``id``; ISO dates; known value
  modifiers; condition identifiers that exist).  It is *not* pySigma
  and does not fetch the official JSON schema: backend conversion can
  still reject a rule that passes here, which the UI states plainly.
* **Example-event test** — each draft's selection/condition is
  evaluated against the events of the current analysis with Sigma
  semantics for the supported modifiers (exact with wildcards,
  ``contains``/``startswith``/``endswith``, ``all``, ``exists``,
  ``cidr``, numeric comparisons, ``re``).  A selection whose field was
  not retained in the normalized event (for example the DH-011
  ``message`` phrase) is reported ``not_evaluable`` instead of being
  guessed.
* **ATT&CK coverage** — techniques tagged on the drafts, against the
  DH hypothesis catalogue, so gaps are visible rather than implied.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
import uuid
from typing import Any

from .rules import RULES

STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
LOGSOURCE_KEYS = {"category", "product", "service", "definition"}
KNOWN_MODIFIERS = {
    "contains", "startswith", "endswith", "re", "base64", "base64offset",
    "utf16le", "utf16be", "utf16", "wide", "windash", "cidr", "all",
    "exists", "lt", "lte", "gt", "gte", "neq", "expand", "fieldref",
    "cased", "ignorecase",
}
KNOWN_TOP_LEVEL = {
    "title", "id", "name", "related", "taxonomy", "status", "description",
    "license", "references", "author", "date", "modified", "logsource",
    "detection", "fields", "falsepositives", "level", "tags", "scope",
}
# Sigma field -> normalized DetectionHunter event field.
FIELD_MAP = {
    "EventID": "event_id", "Image": "image", "ParentImage": "parent_image",
    "CommandLine": "command_line", "ParentCommandLine": "parent_command_line",
    "QueryName": "query_name", "DestinationIp": "destination_ip",
    "DestinationHostname": "destination_hostname", "SourceIp": "source_ip",
    "Hashes": "hashes", "TargetObject": "target_object", "Details": "details",
    "ImagePath": "service_image", "TaskContent": "task_content",
    "TaskName": "task_name", "TargetImage": "target_image",
    "GrantedAccess": "granted_access", "Computer": "computer",
    "User": "user", "DestinationPort": "destination_port",
    "SourcePort": "source_port", "Protocol": "protocol",
    "message": "message",
}
_TECHNIQUE_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
_TAG_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_.\-]+$")


# ------------------------------------------------------------- YAML subset

def parse_sigma_yaml(text: str) -> dict:
    """Parse the YAML subset Sigma drafts use (maps, lists, scalars).

    Raises ``ValueError`` on anything outside that subset instead of
    guessing; generated drafts always stay inside it.
    """
    lines = []
    for raw in str(text).splitlines():
        if "\t" in raw:
            raise ValueError("tabs are not valid YAML indentation")
        if raw.strip() and not raw.strip().startswith("#"):
            lines.append(raw.rstrip())
    if not lines:
        raise ValueError("empty document")
    pos = 0

    def scalar(raw: str):
        raw = raw.strip()
        if raw.startswith('"'):
            return json.loads(raw)
        if raw.startswith("'") and raw.endswith("'") and len(raw) >= 2:
            return raw[1:-1].replace("''", "'")
        if raw == "[]":
            return []
        if raw == "{}":
            return {}
        if raw in ("true", "True"):
            return True
        if raw in ("false", "False"):
            return False
        if raw in ("null", "~"):
            return None
        try:
            return int(raw)
        except ValueError:
            pass
        try:
            return float(raw)
        except ValueError:
            return raw

    def parse(indent: int):
        nonlocal pos
        if pos >= len(lines):
            return None
        first = lines[pos]
        current = len(first) - len(first.lstrip())
        if current != indent:
            raise ValueError(f"unexpected indentation at line {pos + 1}")
        if first.lstrip().startswith("- "):
            items = []
            while pos < len(lines):
                line = lines[pos]
                if len(line) - len(line.lstrip()) != indent or not line.lstrip().startswith("- "):
                    break
                rest = line.lstrip()[2:]
                if re.match(r"^[^:\s][^:]*:(\s|$)", rest):
                    # Inline first key of a mapping item: rewrite and parse.
                    lines[pos] = " " * (indent + 2) + rest
                    items.append(parse(indent + 2))
                else:
                    items.append(scalar(rest))
                    pos += 1
            return items
        mapping: dict[str, Any] = {}
        while pos < len(lines):
            line = lines[pos]
            if len(line) - len(line.lstrip()) != indent:
                break
            key, separator, rest = line.strip().partition(":")
            if not separator or not key.strip():
                raise ValueError(f"expected 'key: value' at line {pos + 1}")
            key = key.strip().strip('"').strip("'")
            pos += 1
            if rest.strip():
                mapping[key] = scalar(rest)
            elif pos < len(lines):
                next_indent = len(lines[pos]) - len(lines[pos].lstrip())
                mapping[key] = parse(next_indent) if next_indent > indent else None
            else:
                mapping[key] = None
        return mapping

    document = parse(0)
    if pos != len(lines) or not isinstance(document, dict):
        raise ValueError("document is not a single mapping")
    return document


# ------------------------------------------------------------- validation

def _condition_identifiers(condition: str) -> list[str]:
    tokens = re.findall(r"[A-Za-z_][\w*]*", condition)
    return [token for token in tokens
            if token.casefold() not in ("and", "or", "not", "of", "them", "all", "any")]


def validate_sigma_document(document: Any) -> dict:
    """Schema check for one parsed Sigma rule. Errors block, warnings advise."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(document, dict):
        return {"valid": False, "errors": ["document is not a mapping"], "warnings": []}
    title = document.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append("title is required")
    elif len(title) > 256:
        errors.append("title exceeds 256 characters")
    if "id" in document:
        try:
            uuid.UUID(str(document["id"]))
        except (ValueError, AttributeError, TypeError):
            errors.append("id is not a UUID")
    else:
        warnings.append("id missing (spec-optional, expected by SigmaHQ)")
    if "status" in document and document["status"] not in STATUSES:
        errors.append(f"status must be one of {sorted(STATUSES)}")
    if "level" in document and document["level"] not in LEVELS:
        errors.append(f"level must be one of {sorted(LEVELS)}")
    for field in ("date", "modified"):
        if field in document:
            value = str(document[field])
            if re.fullmatch(r"\d{4}/\d{2}/\d{2}", value):
                warnings.append(f"{field} uses legacy YYYY/MM/DD; spec 2.x wants YYYY-MM-DD")
            elif not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                errors.append(f"{field} must be YYYY-MM-DD")
    for field in ("author", "description", "license", "name"):
        if field in document and not isinstance(document[field], str):
            errors.append(f"{field} must be a string")
    references = document.get("references")
    if references is not None and (
            not isinstance(references, list)
            or not all(isinstance(item, str) for item in references)):
        errors.append("references must be a list of strings")
    falsepositives = document.get("falsepositives")
    if falsepositives is not None and not isinstance(falsepositives, (list, str)):
        errors.append("falsepositives must be a list or string")
    tags = document.get("tags")
    if tags is not None:
        if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
            errors.append("tags must be a list of strings")
        else:
            for tag in tags:
                if not _TAG_RE.match(tag):
                    warnings.append(f"tag '{tag}' is not namespace.value shaped")
    logsource = document.get("logsource")
    if not isinstance(logsource, dict) or not logsource:
        errors.append("logsource is required and must be a non-empty mapping")
    else:
        for key, value in logsource.items():
            if key not in LOGSOURCE_KEYS:
                warnings.append(f"logsource key '{key}' is not in the specification")
            if not isinstance(value, str):
                errors.append(f"logsource.{key} must be a string")
    detection = document.get("detection")
    if not isinstance(detection, dict) or not detection:
        errors.append("detection is required and must be a non-empty mapping")
    else:
        condition = detection.get("condition")
        selections = {key: value for key, value in detection.items() if key != "condition"}
        if not isinstance(condition, str) or not condition.strip():
            errors.append("detection.condition is required")
        if not selections:
            errors.append("detection needs at least one search identifier")
        for name, selection in selections.items():
            _validate_selection(name, selection, errors)
        if isinstance(condition, str) and selections:
            referenced: set[str] = set()
            for identifier in _condition_identifiers(condition):
                if "*" in identifier:
                    matched = [name for name in selections
                               if fnmatch.fnmatchcase(name, identifier)]
                    if not matched:
                        errors.append(f"condition references unknown identifier '{identifier}'")
                    referenced.update(matched)
                elif identifier in selections:
                    referenced.add(identifier)
                else:
                    errors.append(f"condition references unknown identifier '{identifier}'")
            for name in selections:
                if name not in referenced and "them" not in condition.casefold():
                    warnings.append(f"selection '{name}' is not referenced by the condition")
    for key in document:
        if key not in KNOWN_TOP_LEVEL:
            warnings.append(f"custom top-level field '{key}'")
    return {"valid": not errors, "errors": errors, "warnings": warnings}


def _validate_selection(name: str, selection: Any, errors: list[str]) -> None:
    if isinstance(selection, list):
        if not selection:
            errors.append(f"selection '{name}' is empty")
        for item in selection:
            if isinstance(item, dict):
                _validate_selection(name, item, errors)
            elif not isinstance(item, (str, int, float, bool)):
                errors.append(f"selection '{name}' has a non-scalar list item")
        return
    if not isinstance(selection, dict) or not selection:
        errors.append(f"selection '{name}' must be a non-empty mapping or list")
        return
    for key, value in selection.items():
        field, _, modifiers = str(key).partition("|")
        if not field.strip():
            errors.append(f"selection '{name}' has an empty field name")
        for modifier in modifiers.split("|") if modifiers else []:
            if modifier not in KNOWN_MODIFIERS:
                errors.append(f"selection '{name}': unknown modifier '{modifier}'")
        values = value if isinstance(value, list) else [value]
        if not values or any(not isinstance(item, (str, int, float, bool))
                             for item in values):
            errors.append(f"selection '{name}': '{key}' values must be scalars")


def validate_sigma_rule(rule: Any) -> dict:
    """Validate a SigmaRule, YAML text or parsed document."""
    document = _as_document(rule)
    if isinstance(document, dict) and "_parse_error" in document:
        return {"valid": False, "errors": [document["_parse_error"]], "warnings": []}
    return validate_sigma_document(document)


def _as_document(rule: Any) -> dict:
    if isinstance(rule, dict):
        return rule
    text = getattr(rule, "yaml_text", None) or (rule if isinstance(rule, str) else "")
    try:
        return parse_sigma_yaml(text)
    except (ValueError, json.JSONDecodeError) as exc:
        return {"_parse_error": f"YAML parse failed: {exc}"}


# ------------------------------------------------------- example testing

def _event_value(event: dict, sigma_field: str) -> tuple[Any, bool]:
    """(value, retained) for a Sigma field in a normalized event."""
    normalized = FIELD_MAP.get(sigma_field)
    if normalized and event.get(normalized) not in (None, ""):
        return event[normalized], True
    if normalized and normalized in event:
        return event.get(normalized), True
    raw = event.get("raw")
    if isinstance(raw, dict):
        wanted = sigma_field.casefold()
        stack = [raw]
        seen = 0
        while stack and seen < 2000:
            current = stack.pop()
            seen += 1
            if isinstance(current, dict):
                for key, value in current.items():
                    if str(key).casefold() == wanted and isinstance(value, (str, int, float)):
                        return value, True
                    if isinstance(value, (dict, list)):
                        stack.append(value)
            elif isinstance(current, list):
                stack.extend(current)
    return None, False


def _match_one(expected: Any, actual: Any, modifiers: list[str]) -> bool | None:
    if "exists" in modifiers:
        return bool(actual not in (None, "")) == bool(expected)
    if actual in (None, ""):
        return False
    if "cidr" in modifiers:
        try:
            return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            return False
    for modifier, compare in (("lt", lambda a, b: a < b), ("lte", lambda a, b: a <= b),
                              ("gt", lambda a, b: a > b), ("gte", lambda a, b: a >= b)):
        if modifier in modifiers:
            try:
                return compare(float(actual), float(expected))
            except (TypeError, ValueError):
                return False
    text, needle = str(actual).casefold(), str(expected).casefold()
    if "re" in modifiers:
        if len(str(expected)) > 512:
            return None
        try:
            return re.search(str(expected), str(actual), re.IGNORECASE) is not None
        except re.error:
            return None
    if "contains" in modifiers:
        result = needle in text
    elif "startswith" in modifiers:
        result = text.startswith(needle)
    elif "endswith" in modifiers:
        result = text.endswith(needle)
    elif isinstance(expected, (int, float)) and not isinstance(expected, bool):
        try:
            result = float(actual) == float(expected)
        except (TypeError, ValueError):
            result = text == needle
    elif "*" in needle or "?" in needle:
        result = fnmatch.fnmatchcase(text, needle)
    else:
        result = text == needle
    return not result if "neq" in modifiers else result


def _match_selection(selection: Any, event: dict) -> bool | None:
    if isinstance(selection, list):
        results = []
        for item in selection:
            if isinstance(item, dict):
                results.append(_match_selection(item, event))
            else:  # keywords list: search retained text fields
                haystack = " ".join(str(event.get(field, "")) for field in
                                    ("message", "command_line", "signature", "url"))
                results.append(str(item).casefold() in haystack.casefold())
        if any(result is True for result in results):
            return True
        return None if any(result is None for result in results) else False
    if not isinstance(selection, dict):
        return None
    outcome: bool | None = True
    for key, value in selection.items():
        field, _, modifier_text = str(key).partition("|")
        modifiers = modifier_text.split("|") if modifier_text else []
        actual, retained = _event_value(event, field)
        if not retained and "exists" not in modifiers:
            outcome = None if outcome is not False else outcome
            continue
        values = value if isinstance(value, list) else [value]
        results = [_match_one(expected, actual, modifiers) for expected in values]
        if "all" in modifiers:
            field_result = False if any(r is False for r in results) else (
                None if any(r is None for r in results) else True)
        else:
            field_result = True if any(r is True for r in results) else (
                None if any(r is None for r in results) else False)
        if field_result is False:
            outcome = False
        elif field_result is None and outcome is True:
            outcome = None
    return outcome


def _eval_condition(condition: str, results: dict[str, bool | None]) -> bool | None:
    tokens = re.findall(r"\(|\)|[A-Za-z_][\w*]*|\d+", condition)
    pos = 0

    def peek() -> str:
        return tokens[pos] if pos < len(tokens) else ""

    def take() -> str:
        nonlocal pos
        token = peek()
        pos += 1
        return token

    def combine(values: list[bool | None], mode: str) -> bool | None:
        if mode == "all":
            return False if any(v is False for v in values) else (
                None if any(v is None for v in values) else True)
        return True if any(v is True for v in values) else (
            None if any(v is None for v in values) else False)

    def primary() -> bool | None:
        token = take()
        if token == "(":
            value = parse_or()
            if peek() == ")":
                take()
            return value
        if token.casefold() == "not":
            value = primary()
            return None if value is None else not value
        if token.isdigit() or token.casefold() in ("all", "any"):
            mode = "all" if token.casefold() == "all" else "any"
            if peek().casefold() == "of":
                take()
            target = take()
            if target.casefold() == "them":
                return combine(list(results.values()), mode)
            names = [name for name in results if fnmatch.fnmatchcase(name, target)]
            return combine([results[name] for name in names], mode) if names else None
        if token in results:
            return results[token]
        return None

    def parse_and() -> bool | None:
        value = primary()
        while peek().casefold() == "and":
            take()
            value = combine([value, primary()], "all")
        return value

    def parse_or() -> bool | None:
        value = parse_and()
        while peek().casefold() == "or":
            take()
            value = combine([value, parse_and()], "any")
        return value

    if not tokens:
        return None
    return parse_or()


def match_sigma_document(document: dict, event: dict) -> bool | None:
    """True/False, or None when a needed field was not retained."""
    detection = document.get("detection") if isinstance(document, dict) else None
    if not isinstance(detection, dict):
        return None
    results = {name: _match_selection(selection, event)
               for name, selection in detection.items() if name != "condition"}
    return _eval_condition(str(detection.get("condition", "")), results)


def test_sigma_rules(rules: list, events: list[dict]) -> list[dict]:
    """Validate each draft and test it against the example events."""
    report = []
    for rule in rules:
        document = _as_document(rule)
        validation = validate_sigma_rule(rule)
        matched, evaluable = [], 0
        if validation["valid"] and isinstance(document, dict):
            for event in events or []:
                outcome = match_sigma_document(document, event)
                if outcome is not None:
                    evaluable += 1
                if outcome is True:
                    matched.append(event.get("index"))
        if not validation["valid"]:
            status = "invalid"
        elif matched:
            status = "matched"
        elif evaluable:
            status = "no_match"
        else:
            status = "not_evaluable"
        report.append({
            "filename": getattr(rule, "filename", ""),
            "rule_id": getattr(rule, "rule_id", ""),
            "title": document.get("title", "") if isinstance(document, dict) else "",
            "valid": validation["valid"], "errors": validation["errors"],
            "warnings": validation["warnings"], "status": status,
            "matched_events": matched, "evaluable_events": evaluable,
            "total_events": len(events or []),
        })
    return report


# ------------------------------------------------------------- coverage

def attack_coverage(rules: list) -> dict:
    """ATT&CK techniques tagged on the drafts vs the DH catalogue."""
    catalogue = sorted({rule.attack.upper() for rule in RULES})
    by_technique: dict[str, dict] = {}
    tactics: set[str] = set()
    untagged = 0
    for rule in rules:
        document = _as_document(rule)
        tags = document.get("tags") if isinstance(document, dict) else None
        techniques = []
        for tag in tags or []:
            match = _TECHNIQUE_RE.match(str(tag))
            if match:
                techniques.append(match.group(1).upper())
            elif str(tag).startswith("attack."):
                tactics.add(str(tag).split(".", 1)[1])
        if not techniques:
            untagged += 1
        for technique in techniques:
            entry = by_technique.setdefault(
                technique, {"technique": technique, "rules": 0, "rule_ids": []})
            entry["rules"] += 1
            rule_id = getattr(rule, "rule_id", "")
            if rule_id and rule_id not in entry["rule_ids"]:
                entry["rule_ids"].append(rule_id)
    covered = sorted(set(by_technique) & set(catalogue))
    return {
        "techniques": [by_technique[key] for key in sorted(by_technique)],
        "tactics": sorted(tactics),
        "catalogue": catalogue,
        "covered_catalogue": covered,
        "missing_catalogue": [item for item in catalogue if item not in by_technique],
        "catalogue_total": len(catalogue),
        "percent": round(100 * len(covered) / len(catalogue)) if catalogue else 0,
        "untagged_rules": untagged,
        "total_rules": len(rules),
    }
