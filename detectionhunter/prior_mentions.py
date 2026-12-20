"""«Ya visto en la suite» panel for the current run (tanda 4).

Reuses hunter-shared ``find_prior_mentions`` / ``render_prior_mentions``
exactly as InfoHunter does for domains/IPs: read-only lookup in the
shared local index, no network, no automatic attribution — a prior
match is a lead to verify in its original context, and a finding here
remains a hypothesis, not a confirmed intrusion. When the shared index
does not exist yet the lookup returns [] and the panel says so
honestly instead of creating anything or failing.

Checked entities are only the run's IP/domain/hash indicators and any
CVE present in finding entity values — never hostnames, users, paths
or command fragments from the analysed logs. Matched entities (from
findings) come first, then unmatched input indicators; the panel is
capped at ``MAX_ENTITIES`` with an on-screen note when the run carries
more. This run's own indexed findings are excluded so it never
"warns about itself".
"""
from __future__ import annotations

import re

from detectionhunter.indicators import normalize_indicator

MAX_ENTITIES = 10
MENTIONS_PER_ENTITY = 10
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _entity_value(value: object) -> str:
    """Canonical IP/domain/hash/CVE from a raw value, or ""."""
    text = str(value or "").strip()
    cve = _CVE_RE.search(text)
    if cve and cve.group(0).casefold() == text.casefold():
        return cve.group(0).upper()
    indicator = normalize_indicator(text)
    return indicator.value if indicator else ""


def run_entities(findings, indicators) -> list[str]:
    """Deduped checkable entities: finding entities first, then inputs."""
    from hunter_bridge import normalize_entity

    seen: set[str] = set()
    entities: list[str] = []

    def add(value: object) -> None:
        canonical = _entity_value(value)
        normalized = normalize_entity(canonical)
        if canonical and normalized not in seen:
            seen.add(normalized)
            entities.append(canonical)

    for finding in findings or []:
        if isinstance(finding, dict):
            for value in finding.get("entity_values", []) or []:
                add(value)
    for indicator in indicators or []:
        add(getattr(indicator, "value", indicator))
    return entities


def run_exclude(findings) -> set[tuple[str, str]]:
    """This run's own indexed findings."""
    return {("DetectionHunter", str(finding["id"]))
            for finding in findings or []
            if isinstance(finding, dict) and finding.get("id")}


def collect_prior_mentions(entities, exclude=None) -> list[tuple[str, list[dict]]]:
    """[(entity, mentions)] for the capped entity list; []-safe.

    ``find_prior_mentions`` already returns [] when the shared index is
    absent/corrupt and never creates it or touches the network.
    """
    from hunter_bridge import find_prior_mentions

    return [
        (entity, find_prior_mentions(entity, limit=MENTIONS_PER_ENTITY,
                                     exclude=exclude))
        for entity in list(entities)[:MAX_ENTITIES]
    ]


def render_prior_panel(findings, indicators, language: str = "es") -> int:
    """Render the «ya visto en la suite» expander; returns mention count."""
    import streamlit as st

    from hunter_bridge import render_prior_mentions
    from hunter_common import t

    entities = run_entities(findings, indicators)
    if not entities:
        return 0
    collected = collect_prior_mentions(entities, exclude=run_exclude(findings))
    total = sum(len(mentions) for _entity, mentions in collected)
    with st.expander(t("Ya visto en la suite", "Already seen in the suite")):
        if not total:
            st.caption(t(
                "Sin menciones previas de los indicadores de esta "
                "ejecución (" + ", ".join(f"«{e}»" for e, _m in collected)
                + ") en el índice compartido local (consulta solo local, "
                "sin red; si el índice aún no existe, no se crea).",
                "No prior mentions of this run's indicators ("
                + ", ".join(f"“{e}”" for e, _m in collected)
                + ") in the local shared index (local-only lookup, no "
                "network; a missing index is not created).",
            ))
        for entity, mentions in collected:
            if mentions:
                render_prior_mentions(entity, mentions, language=language)
        if len(entities) > MAX_ENTITIES:
            st.caption(t(
                f"La ejecución tiene {len(entities)} entidades "
                f"consultables; se comprueban las primeras {MAX_ENTITIES} "
                "(primero las que coinciden en hallazgos).",
                f"The run has {len(entities)} checkable entities; the "
                f"first {MAX_ENTITIES} are checked (finding matches first).",
            ))
    return total
