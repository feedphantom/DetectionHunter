"""Downloadable detection report (PDF + standalone HTML), same template
as the rest of the suite.

Hypotheses and IoC matches with their bounded evidence, plus the
experimental Sigma drafts derived from the same findings. A finding is
an investigation lead: it does not confirm an intrusion, and an IoC
match does not establish that the indicator is malicious. Everything is
marked unverified; original records are never embedded.
"""
from __future__ import annotations

import html
import json
from collections import Counter

from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, Spacer

from hunter_common import utc_now

from .report_template import (build_report_pdf, bullets, data_table, esc,
                              styles, warning_box)
from .sigma import sigma_rules
from .tlp import normalize_tlp, tlp_colors, tlp_guidance

_MAX_FINDINGS = 200
_MAX_SIGMA = 50
_MAX_EVIDENCE_CHARS = 2000


def _title(finding: dict, lang: str) -> str:
    if lang == "en" and finding.get("title_en"):
        return str(finding["title_en"])
    return str(finding.get("title") or "—")


def _evidence_text(finding: dict) -> tuple[str, bool]:
    text = json.dumps(finding.get("evidence") or {}, ensure_ascii=False,
                      indent=2, default=str)
    return text[:_MAX_EVIDENCE_CHARS], len(text) > _MAX_EVIDENCE_CHARS


def _model(findings, label, lang):
    findings = list(findings or [])
    kinds = Counter(str(f.get("kind") or "—") for f in findings)
    severities = Counter(str(f.get("severity") or "info") for f in findings)
    rules = Counter(str(f.get("rule_id") or "—") for f in findings)
    return findings, kinds, severities, rules


def export_pdf(findings, *, label: str = "", indicators=(),
               language: str = "es", tlp: str | None = None,
               generated_at: str | None = None) -> bytes:
    lang = "es" if language == "es" else "en"
    level = normalize_tlp(tlp)
    generated = generated_at or utc_now()
    st = styles()

    def tr(es, en):
        return es if lang == "es" else en

    findings, kinds, severities, rules = _model(findings, label, lang)
    shown = findings[:_MAX_FINDINGS]
    sigma = sigma_rules(findings, limit=_MAX_SIGMA)

    summary = [
        warning_box(esc(tr(
            "(!) Sin verificar: un hallazgo es una pista para investigar; "
            "no confirma una intrusión ni que un indicador sea malicioso.",
            "(!) Unverified: a finding is an investigation lead; it does "
            "not confirm an intrusion or that an indicator is "
            "malicious.")), st),
        Spacer(1, 3 * mm),
        data_table(
            [tr("Concepto", "Item"), tr("Valor", "Value")],
            [[esc(name), esc(value)] for name, value in (
                (tr("Análisis", "Analysis"), label or "—"),
                (tr("Hallazgos", "Findings"), len(findings)),
                (tr("Hipótesis", "Hypotheses"), kinds.get("hypothesis", 0)),
                (tr("Coincidencias IoC", "IoC matches"),
                 kinds.get("ioc_match", 0)),
                (tr("Indicadores de entrada", "Input indicators"),
                 len(list(indicators or ()))),
                (tr("Severidades", "Severities"),
                 ", ".join(f"{k}: {v}" for k, v in sorted(severities.items()))
                 or "—"),
                (tr("Reglas", "Rules"),
                 ", ".join(f"{k}: {v}" for k, v in sorted(rules.items()))
                 or "—"),
                (tr("Borradores Sigma", "Sigma drafts"), len(sigma)),
                (tr("Clasificación", "Classification"), level),
            )], [55 * mm, 115 * mm], st),
    ]
    if len(findings) > len(shown):
        summary.append(Paragraph(esc(tr(
            f"Informe truncado: se detallan {len(shown)} de "
            f"{len(findings)} hallazgos. El bundle JSON conserva la "
            "selección completa.",
            f"Report truncated: {len(shown)} of {len(findings)} findings "
            "are detailed. The JSON bundle keeps the full selection.")),
            st["muted"]))

    rows = [[esc(f.get("rule_id") or "—"), esc(_title(f, lang)),
             esc(f.get("severity") or "—"), esc(f.get("kind") or "—"),
             esc(f.get("event_at") or "—"),
             esc(", ".join(f.get("entity_values") or []) or "—")]
            for f in shown]
    findings_section = [data_table(
        [tr("Regla", "Rule"), tr("Hallazgo", "Finding"),
         tr("Severidad", "Severity"), tr("Tipo", "Kind"),
         tr("Fecha del evento", "Event time"),
         tr("Entidades", "Entities")],
        rows, [18 * mm, 52 * mm, 20 * mm, 24 * mm, 28 * mm, 28 * mm], st,
        empty_text=esc(tr("Sin hallazgos.", "No findings.")))]
    for finding in shown:
        evidence, truncated = _evidence_text(finding)
        findings_section.append(Paragraph(
            f"<b>{esc(finding.get('rule_id') or '—')} · "
            f"{esc(_title(finding, lang))}</b> — (!) "
            f"{esc(tr('Sin verificar', 'Unverified'))}", st["subsection"]))
        if finding.get("summary"):
            findings_section.append(esc(finding["summary"]))
        findings_section.append(Paragraph(esc(
            f"{tr('Equipo', 'Computer')}: {finding.get('computer') or '—'} · "
            f"Event ID: {finding.get('event_id')} · "
            f"{tr('Archivo de origen', 'Source file')}: "
            f"{finding.get('source_file') or '—'}"), st["muted"]))
        findings_section.append(Paragraph(
            esc(evidence).replace("\n", "<br/>").replace(" ", "&nbsp;"),
            st["code"]))
        if truncated:
            findings_section.append(Paragraph(esc(tr(
                f"Evidencia truncada a {_MAX_EVIDENCE_CHARS} caracteres.",
                f"Evidence truncated to {_MAX_EVIDENCE_CHARS} characters.")),
                st["muted"]))

    sigma_section = [Paragraph(esc(tr(
        "Borradores experimentales derivados solo de estos hallazgos: "
        "revísalos, ajústalos y pruébalos antes de producción. Pueden "
        "contener indicadores, rutas y fragmentos de comandos.",
        "Experimental drafts derived only from these findings: review, "
        "tune and test before production. They may contain indicators, "
        "paths and command fragments.")), st["muted"])]
    if not sigma:
        sigma_section.append(Paragraph(esc(tr(
            "Ningún hallazgo permite generar una regla Sigma sin inventar "
            "valores.",
            "No finding can produce a Sigma rule without inventing "
            "values.")), st["muted"]))
    for rule in sigma:
        sigma_section.append(Paragraph(
            f"<b>{esc(rule.filename)}</b> · {esc(rule.level)}",
            st["subsection"]))
        sigma_section.append(Paragraph(
            esc(rule.yaml_text).replace("\n", "<br/>")
            .replace(" ", "&nbsp;"), st["code"]))

    limitations = [bullets([esc(text) for text in (
        tr("Análisis local; los comandos de los registros se tratan solo "
           "como texto y nunca se ejecutan.",
           "Local analysis; commands in records are treated only as text "
           "and never executed."),
        tr("Sin atribución automática y sin registros originales en el "
           "informe; revisa hosts, rutas y líneas de comandos antes de "
           "compartir.",
           "No automatic attribution and no original records in the "
           "report; review hostnames, paths and command lines before "
           "sharing."),
        tlp_guidance(level, lang),
    )], st["body"])]

    return build_report_pdf(
        tool="DetectionHunter",
        title=label or tr("Informe de detección", "Detection report"),
        subtitle=tr("Informe de detección", "Detection report"),
        subject=tr("Informe DetectionHunter", "DetectionHunter report"),
        language=lang, tlp=level, generated_at=generated,
        sections=(
            (tr("Resumen ejecutivo", "Executive summary"), summary),
            (tr("Hallazgos e hipótesis", "Findings and hypotheses"),
             findings_section),
            (tr("Borradores Sigma", "Sigma drafts"), sigma_section),
            (tr("Limitaciones", "Limitations"), limitations),
        ))


def export_html(findings, *, label: str = "", indicators=(),
                language: str = "es", tlp: str | None = None,
                generated_at: str | None = None) -> bytes:
    """Standalone, escaped HTML version of the same report."""
    lang = "es" if language == "es" else "en"
    level = normalize_tlp(tlp)
    bg, fg = tlp_colors(level)
    generated = generated_at or utc_now()

    def tr(es, en):
        return es if lang == "es" else en

    def e(value):
        return html.escape("" if value is None else str(value), quote=True)

    findings, kinds, severities, rules = _model(findings, label, lang)
    shown = findings[:_MAX_FINDINGS]
    sigma = sigma_rules(findings, limit=_MAX_SIGMA)
    parts = [
        f'<p class="tlp" style="background:{bg};color:{fg}">{e(level)}</p>',
        f'<header><p class="eyebrow">DetectionHunter · '
        f'{e(tr("Informe de detección", "Detection report"))}</p>',
        f'<h1>{e(label or tr("Informe de detección", "Detection report"))}</h1>',
        f'<p class="muted">{e(tr("Generado", "Generated"))}: {e(generated)} · '
        f'{e(level)} · {e(tlp_guidance(level, lang))}</p></header>',
        f'<p class="alert">⚠ {e(tr("Sin verificar: un hallazgo es una pista para investigar; no confirma una intrusión ni que un indicador sea malicioso.", "Unverified: a finding is an investigation lead; it does not confirm an intrusion or that an indicator is malicious."))}</p>',
        f'<section><h2>{e(tr("Resumen ejecutivo", "Executive summary"))}</h2><ul>',
        f'<li><strong>{len(findings)}</strong> {e(tr("hallazgos", "findings"))}</li>',
        f'<li><strong>{kinds.get("hypothesis", 0)}</strong> {e(tr("hipótesis", "hypotheses"))}</li>',
        f'<li><strong>{kinds.get("ioc_match", 0)}</strong> {e(tr("coincidencias IoC", "IoC matches"))}</li>',
        f'<li><strong>{len(sigma)}</strong> {e(tr("borradores Sigma", "Sigma drafts"))}</li>',
        '</ul></section>',
        f'<section><h2>{e(tr("Hallazgos e hipótesis", "Findings and hypotheses"))} ({len(shown)})</h2>',
    ]
    if len(findings) > len(shown):
        parts.append(f'<p class="muted">{e(tr(f"Informe truncado: {len(shown)} de {len(findings)}.", f"Report truncated: {len(shown)} of {len(findings)}."))}</p>')
    for finding in shown:
        evidence, truncated = _evidence_text(finding)
        parts.append(
            f'<article><h3>{e(finding.get("rule_id") or "—")} · '
            f'{e(_title(finding, lang))} '
            f'<span class="badge">⚠ {e(tr("Sin verificar", "Unverified"))}</span></h3>'
            f'<div class="text">{e(finding.get("summary"))}</div>'
            f'<p class="muted">{e(finding.get("severity"))} · '
            f'{e(finding.get("kind"))} · {e(finding.get("event_at"))} · '
            f'{e(", ".join(finding.get("entity_values") or []))}</p>'
            f'<pre>{e(evidence)}</pre>'
            + (f'<p class="muted">{e(tr("Evidencia truncada.", "Evidence truncated."))}</p>'
               if truncated else '')
            + '</article>')
    parts.append(f'</section><section><h2>{e(tr("Borradores Sigma", "Sigma drafts"))} ({len(sigma)})</h2>')
    parts.append(f'<p class="muted">{e(tr("Borradores experimentales: revísalos y pruébalos antes de producción.", "Experimental drafts: review and test before production."))}</p>')
    for rule in sigma:
        parts.append(f'<h3>{e(rule.filename)} · {e(rule.level)}</h3>'
                     f'<pre>{e(rule.yaml_text)}</pre>')
    parts.append(f'</section><section><h2>{e(tr("Limitaciones", "Limitations"))}</h2>')
    parts.append(f'<p>{e(tr("Análisis local, sin atribución automática y sin registros originales. La clasificación TLP es una instrucción de compartición, no un control técnico.", "Local analysis, no automatic attribution and no original records. The TLP classification is a sharing instruction, not a technical control."))}</p></section>')
    parts.append(f'<p class="tlp" style="background:{bg};color:{fg}">{e(level)}</p>')
    style = (
        "body{font:16px/1.6 system-ui,sans-serif;max-width:1000px;margin:40px auto;padding:0 24px;color:#192838}"
        "h2{border-bottom:2px solid #ccd5de;padding-bottom:6px;margin-top:36px}"
        ".eyebrow{font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#526071}"
        ".tlp{font-weight:800;text-align:center;border:1.5px solid #000;padding:6px;letter-spacing:.06em}"
        ".alert{border:1.5px solid #b7791f;background:#fdf0d5;border-radius:8px;padding:12px 16px;font-weight:600}"
        "article{border:1px solid #ccd5de;border-left:6px solid #b7791f;border-radius:8px;margin:20px 0;padding:20px}"
        ".badge{border:1.5px solid currentColor;border-radius:999px;padding:0 10px;font-size:.82em;font-weight:700;color:#8a5a00;background:#fdf0d5}"
        ".text,pre{white-space:pre-wrap;overflow-wrap:anywhere}pre{background:#f2f5f8;padding:12px;border-radius:6px}"
        ".muted{color:#526071}"
        "@media print{@page{margin:18mm 15mm}body{margin:0;max-width:none;font-size:11pt}}"
    )
    document = (
        f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta name="classification" content="{e(level)}">'
        '<meta http-equiv="Content-Security-Policy" content="default-src '
        '&#39;none&#39;; style-src &#39;unsafe-inline&#39;; base-uri '
        '&#39;none&#39;; form-action &#39;none&#39;">'
        f'<title>DetectionHunter · {e(level)}</title><style>{style}</style>'
        '</head><body>' + "".join(parts) + '</body></html>')
    return document.encode("utf-8")
