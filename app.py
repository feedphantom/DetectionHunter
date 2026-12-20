"""DetectionHunter Streamlit application. Run locally; no network collection."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import streamlit as st

from detectionhunter.engine import analyze, bundle_bytes, findings_csv, results_bundle
from detectionhunter.history import get_run, list_runs, save_run
from detectionhunter.indicators import MAX_INDICATORS, indicators_from_bundle, parse_indicators
from detectionhunter.ingest import LogFormatError, parse_events, parse_events_with_warnings
from detectionhunter.prior_mentions import render_prior_panel
from detectionhunter.report import export_html as export_report_html
from detectionhunter.report import export_pdf as export_report_pdf
from detectionhunter.rules import RULE_BY_ID, RULES
from detectionhunter.sigma import MAX_SIGMA_RULES, sigma_rules, sigma_zip
from detectionhunter.sigma_validate import attack_coverage, test_sigma_rules
from detectionhunter.tlp import DEFAULT_TLP, TLP_LEVELS
from detectionhunter.workspace import clear_history_and_index
from hunter_common import load_bundle, render_brand_footer, safe_web_url, setup_page, t
from hunter_osint import render_enrichment
from ui_states import (
    EXPORT_SHORTCUT,
    PRIMARY_SHORTCUT,
    empty_state,
    loading,
    not_started_state,
    render_ui_preferences,
    table_row_height,
)

BASE = Path(__file__).resolve().parent
setup_page("DetectionHunter", "Windows / Sysmon / Linux auth · " + t("Hipótesis explicables y coincidencias de indicadores", "Explainable hypotheses and indicator matches"), "🛡️")
render_ui_preferences()
ui_language = st.session_state.get('ui_language', 'es')

for key, default in {"dh_events": [], "dh_findings": [], "dh_indicators": [], "dh_status": {}, "dh_label": "", "dh_indicator_text": "", "dh_has_run": False, "dh_warnings": []}.items():
    st.session_state.setdefault(key, default)

PAGES = {"analysis": ("Análisis", "Analysis"), "library": ("Biblioteca", "Library"), "results": ("Resultados", "Results"), "exchange": ("Intercambio", "Exchange")}
page = st.sidebar.radio(t("Espacio de trabajo", "Workspace"), list(PAGES), format_func=lambda value: t(*PAGES[value]))
st.sidebar.caption(t("Análisis local. Enriquecimiento externo solo bajo consulta explícita en Resultados. Los comandos de los registros solo se tratan como texto.", "Local analysis. External enrichment only after an explicit query in Results. Commands in log records are treated only as text."))
st.info(t("Un hallazgo es una pista para investigar. No confirma una intrusión ni determina por sí solo si un indicador es malicioso.", "A finding is an investigation lead. It does not confirm an intrusion or establish that an indicator is malicious."), icon="🧭")


def index_results(bundle):
    try:
        from hunter_bridge import index_bundle
        index_bundle(bundle)
    except ImportError:
        pass
    except (ValueError, OSError, sqlite3.Error) as exc:
        st.warning(t('Resultados disponibles; no se pudo actualizar el índice local: ', 'Results available; local index update failed: ') + str(exc))


def add_osint_finding(finding):
    findings = st.session_state.dh_findings
    if not any(item['id'] == finding['id'] for item in findings):
        findings.append(finding)
    index_results(results_bundle(findings, st.session_state.dh_indicators))


def store_results(events, indicators, enabled, label, persist=False, warnings=()):
    status = {}
    findings = analyze(events, indicators, enabled, status=status)
    st.session_state.update(dh_events=events, dh_findings=findings, dh_indicators=indicators, dh_status=status, dh_label=label, dh_has_run=True, dh_warnings=list(warnings))
    # Each new run owns its query cache. Repeat network requests within it
    # require the analyst to choose the explicit refresh control.
    st.session_state.pop('dh_osint_cache', None)
    index_results(results_bundle(findings, indicators))
    if persist:
        try:
            save_run(label, len(events), results_bundle(findings, indicators))
            st.success(t("Historial guardado: solo hallazgos y evidencia minimizada.", "History saved: findings and minimized evidence only."))
        except (OSError, sqlite3.Error, ValueError) as exc:
            st.warning(t("Resultados disponibles; no se pudo guardar el historial: ", "Results available; history could not be saved: ") + str(exc))


def run_metrics():
    findings = st.session_state.dh_findings
    a, b, c, d = st.columns(4)
    a.metric(t("Eventos cargados", "Loaded events"), len(st.session_state.dh_events) or st.session_state.dh_status.get("total_events", 0))
    b.metric(t("Hallazgos", "Findings"), len(findings))
    c.metric(t("Coincidencias IoC", "IoC matches"), sum(item["kind"] == "ioc_match" for item in findings))
    d.metric(t("Hipótesis", "Hypotheses"), sum(item["kind"] == "hypothesis" for item in findings))
    for warning in st.session_state.get("dh_warnings", []):
        st.warning(warning)
    if st.session_state.dh_status.get("limited"):
        st.warning(t("Análisis parcial: se alcanzó el límite de 5.000 hallazgos o 7 MiB de evidencia. Divide el archivo y vuelve a analizar. Eventos revisados: ", "Partial analysis: reached 5,000 findings or 7 MiB of evidence. Split the file and rerun. Events inspected: ") + str(st.session_state.dh_status.get("scanned_events")))


def downloads(findings, key):
    tlp = st.selectbox(t("Clasificación TLP de la exportación", "Export TLP classification"), TLP_LEVELS, index=TLP_LEVELS.index(DEFAULT_TLP), key=f"{key}_tlp", help=t("Se imprime en el informe PDF/HTML, en los metadatos del PDF y del bundle y como comentario en las reglas Sigma. Es una instrucción de compartición, no un control técnico: el fichero no va cifrado. El CSV no lleva marca TLP.", "Printed in the PDF/HTML report, in PDF and bundle metadata and as a comment in Sigma rules. It is a sharing instruction, not a technical control: the file is not encrypted. CSV carries no TLP mark."))
    try:
        data = bundle_bytes(findings, st.session_state.dh_indicators, tlp=tlp)
    except ValueError as exc:
        st.error(str(exc))
        return
    left, right, pdf_col, html_col = st.columns(4)
    left.download_button(t("Descargar hunter.bundle/v1", "Download hunter.bundle/v1"), data, "detectionhunter.bundle.json", "application/json", key=f"{key}_bundle", use_container_width=True, shortcut=EXPORT_SHORTCUT)
    right.download_button(t("Descargar CSV de hallazgos", "Download findings CSV"), findings_csv(findings), "detectionhunter-findings.csv", "text/csv", key=f"{key}_csv", use_container_width=True)
    pdf_col.download_button(t("Descargar informe PDF", "Download PDF report"), export_report_pdf(findings, label=st.session_state.dh_label, indicators=st.session_state.dh_indicators, language=ui_language, tlp=tlp), "detectionhunter-report.pdf", "application/pdf", key=f"{key}_pdf", use_container_width=True)
    html_col.download_button(t("Descargar informe HTML", "Download HTML report"), export_report_html(findings, label=st.session_state.dh_label, indicators=st.session_state.dh_indicators, language=ui_language, tlp=tlp), "detectionhunter-report.html", "text/html", key=f"{key}_html", use_container_width=True)
    with st.expander(t("Reglas Sigma (borradores experimentales)", "Sigma rules (experimental drafts)")):
        st.caption(t("Borradores derivados solo de los hallazgos reales de esta selección: una regla por patrón observado, sin duplicados. Revísalas, ajústalas y pruébalas antes de usarlas en producción; pueden contener indicadores, rutas y fragmentos de comandos de los eventos analizados. No se incluyen el nombre del host ni el archivo de origen. DH-010 no genera borrador; el de DH-011 coincide con líneas individuales de fallo sshd en nivel bajo, sin IP de origen ni usuario objetivo, y necesita correlación en el backend para expresar el umbral.", "Drafts derived only from the real findings in this selection: one rule per observed pattern, deduplicated. Review, tune and test them before production use; they may contain indicators, paths and command fragments from the analysed events. Hostname and source file are not included. DH-010 chains produce no draft; a DH-011 draft matches single sshd failure lines at low level, without source IP or target user, and needs backend correlation to express the threshold."))
        rules = sigma_rules(findings, tlp=tlp)
        if not rules:
            st.info(t("Ningún hallazgo de esta selección permite generar una regla Sigma sin inventar valores.", "No finding in this selection can produce a Sigma rule without inventing values."))
        else:
            if len(rules) >= MAX_SIGMA_RULES:
                st.warning(t(f"Se muestran las primeras {MAX_SIGMA_RULES} reglas únicas; filtra los hallazgos para generar el resto.", f"Showing the first {MAX_SIGMA_RULES} unique rules; filter the findings to generate the rest."))
            report = test_sigma_rules(rules, st.session_state.dh_events)
            valid_count = sum(row["valid"] for row in report)
            matched_count = sum(row["status"] == "matched" for row in report)
            st.caption(t(f"Validación local de esquema: {valid_count}/{len(report)} borradores válidos. Prueba contra los eventos de ejemplo de este análisis: {matched_count} coinciden con al menos un evento. Es una comprobación local del esquema Sigma (campos obligatorios, enums, modificadores, condición) y de la selección, no pySigma ni el conversor de tu backend: una regla válida aquí aún puede necesitar ajustes de campos/categoría en el SIEM. «No evaluable» significa que el campo no se conservó en el evento normalizado (p. ej. el mensaje sshd de DH-011), no que la regla falle.",
                         f"Local schema validation: {valid_count}/{len(report)} drafts valid. Tested against this analysis' example events: {matched_count} match at least one event. This is a local Sigma schema check (required fields, enums, modifiers, condition) plus selection evaluation, not pySigma or your backend converter: a rule valid here may still need field/category tuning in the SIEM. 'Not evaluable' means the field was not retained in the normalized event (e.g. the DH-011 sshd message), not that the rule fails."))
            status_names = {"matched": t("Coincide", "Matched"), "no_match": t("Sin coincidencia", "No match"),
                            "not_evaluable": t("No evaluable", "Not evaluable"), "invalid": t("Inválida", "Invalid")}
            st.dataframe([{t("Regla", "Rule"): row["rule_id"],
                t("Esquema", "Schema"): t("Válida", "Valid") if row["valid"] else "; ".join(row["errors"]),
                t("Prueba en eventos", "Event test"): status_names[row["status"]],
                t("Eventos coincidentes", "Matching events"): ", ".join(str(item) for item in row["matched_events"])}
                for row in report], hide_index=True, width="stretch")
            coverage = attack_coverage(rules)
            st.caption(t(f"Cobertura ATT&CK de estos borradores: {len(coverage['covered_catalogue'])}/{coverage['catalogue_total']} técnicas del catálogo DH ({coverage['percent']}%). Sin cubrir: {', '.join(coverage['missing_catalogue']) or '—'}. Reglas IoC sin técnica: {coverage['untagged_rules']} (una coincidencia exacta no establece técnica).",
                         f"ATT&CK coverage of these drafts: {len(coverage['covered_catalogue'])}/{coverage['catalogue_total']} DH catalogue techniques ({coverage['percent']}%). Missing: {', '.join(coverage['missing_catalogue']) or '—'}. IoC rules without a technique: {coverage['untagged_rules']} (an exact match establishes no technique)."))
            if coverage["techniques"]:
                st.dataframe([{t("Técnica", "Technique"): item["technique"],
                    t("Reglas", "Rules"): item["rules"],
                    t("Hipótesis", "Hypotheses"): ", ".join(item["rule_ids"])}
                    for item in coverage["techniques"]], hide_index=True, width="stretch")
            choice = st.selectbox(t("Regla Sigma", "Sigma rule"), range(len(rules)), format_func=lambda index: f"{rules[index].rule_id} · {rules[index].level} · {rules[index].filename}", key=f"{key}_sigma_choice")
            st.code(rules[choice].yaml_text, language="yaml")
            sigma_left, sigma_right = st.columns(2)
            sigma_left.download_button(t("Descargar esta regla (.yml)", "Download this rule (.yml)"), rules[choice].content, rules[choice].filename, "application/x-yaml", key=f"{key}_sigma_one", use_container_width=True)
            sigma_right.download_button(t(f"Descargar todas en zip ({len(rules)})", f"Download all as zip ({len(rules)})"), sigma_zip(findings, tlp=tlp), "detectionhunter-sigma-rules.zip", "application/zip", key=f"{key}_sigma_zip", use_container_width=True)
    try:
        from hunter_bridge import render_case_handoff
        render_case_handoff(json.loads(data), key=key + '_case_handoff', language=ui_language)
    except ImportError:
        pass
    st.caption(t("Exporta la selección visible. Evidencia acotada y algunos secretos conocidos ocultos; revisa nombres de hosts, rutas y líneas de comandos antes de compartir. No incluye registros originales ni XML de tareas.", "Exports the visible selection. Evidence is bounded and known secret patterns are redacted; review hostnames, paths and command lines before sharing. Original records and task XML are excluded."))


if page == "analysis":
    st.subheader(t("Analizar una exportación local", "Analyze a local export"))
    st.write(t("Carga JSON, JSONL/NDJSON o CSV de Windows/Sysmon, XML Sysmon/WEF, un EVTX nativo (lector BinXML acotado de solo biblioteca estándar), un auth.log/secure de Linux (sshd/sudo/su), o logs de red CEF, LEEF, Zeek (JSON/TSV) y Suricata EVE JSON. Añade indicadores opcionales y elige las hipótesis que quieres comprobar.", "Upload Windows/Sysmon JSON, JSONL/NDJSON or CSV, Sysmon/WEF XML, a native EVTX (bounded standard-library BinXML reader), a Linux auth.log/secure (sshd/sudo/su), or CEF, LEEF, Zeek (JSON/TSV) and Suricata EVE JSON network logs. Add optional indicators and choose hypotheses to evaluate."))
    with st.expander(t("Probar con la demo sin conexión", "Try the offline demo"), expanded=not st.session_state.dh_has_run):
        st.write(t("14 eventos sintéticos: cuatro controles sin coincidencia, tres coincidencias IoC y nueve hipótesis por evento. El hallazgo DH-001 incluye el payload -EncodedCommand decodificado como evidencia de texto. Algunos eventos generan más de un hallazgo. Ningún comando se ejecuta. La correlación DH-010 tiene su propio ejemplo sintético en examples/correlation-chain.jsonl y DH-011 (fuerza bruta SSH) en examples/linux-auth.log.", "14 synthetic events: four unmatched controls, three IoC matches and nine single-event hypotheses. The DH-001 finding includes the -EncodedCommand payload decoded as text evidence. Some events produce multiple findings. No command is executed. The DH-010 correlation has its own synthetic example in examples/correlation-chain.jsonl and DH-011 (SSH brute force) in examples/linux-auth.log."))
        if st.button(t("Cargar y analizar demo", "Load and analyze demo"), type="primary"):
            text = (BASE / "examples" / "indicators.txt").read_text(encoding="utf-8")
            st.session_state.dh_indicator_text = text
            st.session_state.dh_indicator_editor = text
            indicators, _ = parse_indicators(text)
            store_results(parse_events((BASE / "examples" / "demo.jsonl").read_bytes(), "demo.jsonl"), indicators, None, "Demo offline")
            st.success(t("Demo analizada. Abre Resultados para revisar cada explicación.", "Demo analyzed. Open Results to inspect each explanation."))
        if st.button(t("Cargar y analizar ejemplo auth.log (DH-011)", "Load and analyze auth.log example (DH-011)")):
            parsed = parse_events_with_warnings((BASE / "examples" / "linux-auth.log").read_bytes(), "linux-auth.log")
            store_results(parsed.events, [], None, "auth.log demo", warnings=parsed.warnings)
            st.success(t("Ejemplo auth.log analizado. Abre Resultados para revisar DH-011.", "auth.log example analyzed. Open Results to inspect DH-011."))
    uploaded = st.file_uploader(t("Exportación de eventos", "Event export"), type=["json", "jsonl", "ndjson", "csv", "evtx", "xml", "cef", "leef", "tsv", "log", "txt"], key="dh_log_upload")
    st.caption(t("Máximo 10 MiB y 25.000 registros por archivo. CEF/LEEF/Zeek/Suricata se normalizan a campos de red/hash para coincidencia IoC exacta; sin telemetría de proceso no disparan hipótesis de host. XML: eventos Sysmon/Windows (WEF/wevtutil), DTD/ENTITY rechazados. EVTX: lector BinXML acotado; los registros no decodificables se omiten con aviso, nunca se adivinan, y un EVTX grande puede necesitar dividirse o exportarse a JSON/CSV. auth.log: solo se normalizan sshd/sudo/su; el resto se cuenta como aviso. JSON de PowerShell necesita campos de EventData; el mensaje renderizado por sí solo no basta.", "Maximum 10 MiB and 25,000 records per file. CEF/LEEF/Zeek/Suricata normalize to network/hash fields for exact IoC matching; without process telemetry they do not fire host hypotheses. XML: Sysmon/Windows (WEF/wevtutil) events, DTD/ENTITY rejected. EVTX: bounded BinXML reader; undecodable records are skipped with a warning, never guessed, and a large EVTX may need splitting or exporting to JSON/CSV. auth.log: only sshd/sudo/su are normalized; the rest is counted as a warning. PowerShell JSON needs EventData fields; a rendered message alone is insufficient."))
    st.session_state.setdefault("dh_indicator_editor", st.session_state.dh_indicator_text)
    text = st.text_area(t("Indicadores: dominios, IP o MD5/SHA-1/SHA-256", "Indicators: domains, IPs or MD5/SHA-1/SHA-256"), key="dh_indicator_editor", height=150, placeholder="example.test\n203.0.113.42")
    st.session_state.dh_indicator_text = text
    st.caption(t("Extrae también hosts de URL HTTP(S) y acepta example[.]test. Coincidencia exacta: no incluye subdominios automáticamente. Puedes importar indicadores de la suite en Intercambio.", "Also extracts hosts from HTTP(S) URLs and accepts example[.]test. Matching is exact: subdomains are not implicitly included. Import suite indicators in Exchange."))
    enabled = st.multiselect(t("Hipótesis activas", "Enabled hypotheses"), [rule.id for rule in RULES], default=[rule.id for rule in RULES], format_func=lambda rule_id: f"{rule_id} · {t(RULE_BY_ID[rule_id].title_es, RULE_BY_ID[rule_id].title_en)}")
    persist = st.checkbox(t("Guardar historial local de hallazgos (sin registros originales)", "Save local findings history (without original records)"), value=True)
    if st.button(t("Validar y analizar", "Validate and analyze"), type="primary", use_container_width=True, shortcut=PRIMARY_SHORTCUT):
        try:
            indicators, invalid = parse_indicators(text)
            if invalid:
                st.warning(t("Líneas sin indicador válido (se omiten): ", "Lines without a valid indicator (skipped): ") + " | ".join(invalid[:8]))
            parsed = parse_events_with_warnings(uploaded.getvalue(), uploaded.name) if uploaded is not None else None
            events = parsed.events if parsed is not None else st.session_state.dh_events
            ingest_warnings = parsed.warnings if parsed is not None else st.session_state.get("dh_warnings", [])
            if not events:
                st.error(t("Carga un archivo o utiliza la demo.", "Upload a file or load the demo."))
            elif not indicators and not enabled:
                st.error(t("Añade indicadores o activa alguna hipótesis.", "Add indicators or enable a hypothesis."))
            else:
                with loading(t("registros locales", "local records")):
                    store_results(events, indicators, enabled, uploaded.name if uploaded else st.session_state.dh_label, persist, warnings=ingest_warnings)
                st.success(t("Análisis terminado. Consulta Resultados.", "Analysis finished. Open Results."))
                windows_events = [event for event in events if not event.get("auth_program")]
                missing = sum(event.get("event_id") is None for event in windows_events)
                if missing:
                    st.warning(t("Eventos sin EventID reconocido: ", "Events without a recognized EventID: ") + str(missing) + t(". Solo se comprobaron indicadores en sus campos normalizados.", ". Only indicators in normalized fields were checked."))
                no_fields = sum(not any(event.get(field) for field in ("image", "query_name", "destination_ip", "target_object", "service_image", "task_content", "command_line")) for event in windows_events)
                if no_fields:
                    st.caption(t("Eventos con pocos campos de telemetría: ", "Events with sparse telemetry: ") + str(no_fields))
        except (LogFormatError, ValueError, OSError) as exc:
            st.error(str(exc))
    if st.session_state.dh_has_run:
        st.divider()
        run_metrics()
        st.caption(t("Ejecución actual: ", "Current run: ") + st.session_state.dh_label)

elif page == "library":
    st.subheader(t("Biblioteca de hipótesis", "Hypothesis library"))
    st.write(t("Once hipótesis propias y deterministas: nueve por evento y dos correlaciones temporales sencillas (DH-010: Office → intérprete → conexión/DNS en el mismo host en 10 minutos; DH-011: 10 o más fallos SSH desde la misma IP contra el mismo host en 10 minutos en auth.log). No es un motor Sigma completo. El payload PowerShell -enc se decodifica localmente como evidencia de texto acotada; nunca se ejecuta ni se interpreta. Una regla sin los campos necesarios no dispara. En Resultados e Intercambio puedes descargar borradores Sigma experimentales derivados de los hallazgos reales (DH-010 no genera borrador; DH-011 genera uno de línea individual sshd sin IP ni usuario), para revisarlos antes de usarlos.", "Eleven custom deterministic hypotheses: nine single-event rules plus two simple temporal correlations (DH-010: Office → interpreter → connection/DNS on the same host within 10 minutes; DH-011: 10 or more SSH failures from the same IP against the same host within 10 minutes in auth.log). This is not a full Sigma engine. PowerShell -enc payloads are decoded locally as bounded text evidence; they are never executed or interpreted. Rules do not fire when required fields are missing. In Results and Exchange you can download experimental Sigma drafts derived from real findings (DH-010 produces no draft; DH-011 produces a single-line sshd draft without IP or user), to review before use."))
    st.caption(t("Los ID 1/10/12/13/14 se consideran Sysmon si el proveedor/canal lo indica o si ambos faltan. Conserva ProviderName y Channel para evitar ambigüedad. Los eventos Security/System requieren los ID documentados.", "IDs 1/10/12/13/14 are treated as Sysmon when provider/channel identifies it or both are missing. Preserve ProviderName and Channel to avoid ambiguity. Security/System events use the documented IDs."))
    for rule in RULES:
        with st.expander(f"{rule.id} · {t(rule.title_es, rule.title_en)} · {rule.severity}"):
            st.write(t(rule.description_es, rule.description_en))
            st.write(t("**Datos necesarios:** ", "**Required data:** ") + rule.requirements)
            st.write(t("**Posibles falsos positivos:** ", "**Possible false positives:** ") + t(rule.false_positives_es, rule.false_positives_en))
            url = safe_web_url(rule.attack_url)
            if url:
                st.link_button("MITRE ATT&CK " + rule.attack, url)
    st.markdown(t("Referencias primarias: [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [eventos Security](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration), [tareas 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698).", "Primary references: [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Security events](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration), [task event 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)."))

elif page == "results":
    st.subheader(t("Resultados y evidencias", "Results and evidence"))
    if not st.session_state.dh_has_run:
        not_started_state(t("Aún no hay análisis. Usa la demo o carga una exportación.", "No analysis yet. Use the demo or upload an export."))
    else:
        run_metrics()
        findings = st.session_state.dh_findings
        render_prior_panel(findings, st.session_state.dh_indicators, language=ui_language)
        left, right = st.columns(2)
        severities = left.multiselect(t("Severidad", "Severity"), ["critical", "high", "medium", "low", "info"], default=["critical", "high", "medium", "low", "info"])
        rule_ids = sorted({item.get("rule_id", "imported") for item in findings})
        selected_rules = right.multiselect(t("Regla o indicador", "Rule or indicator"), rule_ids, default=rule_ids)
        search = st.text_input(t("Buscar host, título o indicador", "Search host, title or indicator"))
        visible = [item for item in findings if item["severity"] in severities and item.get("rule_id", "imported") in selected_rules and search.casefold() in " ".join([item.get("computer", ""), item.get("title", ""), item.get("title_en", ""), " ".join(item.get("entity_values", []))]).casefold()]
        if not findings:
            st.success(t("No se encontraron coincidencias con esta telemetría y selección. Esto no demuestra ausencia de actividad maliciosa.", "No matches for this telemetry and selection. This does not establish an absence of malicious activity."))
        elif not visible:
            empty_state(filtered=True)
        else:
            rows = [{t("Hora", "Time"): item.get("event_at", ""), t("Host", "Host"): item.get("computer", ""), t("Severidad", "Severity"): item["severity"], t("Regla", "Rule"): item.get("rule_id", ""), t("Hallazgo", "Finding"): t(item["title"], item.get("title_en", item["title"])), "EventID": item.get("event_id"), t("Registro", "Record"): item.get("event_index", "")} for item in visible]
            st.dataframe(rows, width="stretch", hide_index=True, row_height=table_row_height(), alt=t("Tabla de hallazgos", "Findings table"))
            choice = st.selectbox(t("Detalle del hallazgo", "Finding detail"), range(len(visible)), format_func=lambda index: f"{index + 1} · {visible[index].get('rule_id', '')} · {visible[index].get('computer', '')} · {t(visible[index]['title'], visible[index].get('title_en', visible[index]['title']))}")
            finding = visible[choice]
            st.write(finding["summary"])
            st.caption(t("Archivo / registro: ", "File / record: ") + f"{finding.get('source_file', '')} / {finding.get('event_index', '')}")
            rule = RULE_BY_ID.get(finding.get("rule_id"))
            if rule:
                st.write(t("Posibles falsos positivos: ", "Possible false positives: ") + t(rule.false_positives_es, rule.false_positives_en))
                st.link_button("MITRE ATT&CK " + rule.attack, safe_web_url(rule.attack_url))
            evidence = finding.get("evidence", {}) if isinstance(finding.get("evidence", {}), dict) else {}
            decoded_items = evidence.get("decoded_powershell")
            if isinstance(decoded_items, list):
                for item in decoded_items:
                    if isinstance(item, dict) and item.get("status") == "decoded" and isinstance(item.get("decoded_text"), str):
                        st.caption(t("Comando PowerShell decodificado localmente (evidencia de texto, no ejecutado):", "PowerShell command decoded locally (text evidence, not executed):"))
                        st.code(item["decoded_text"], language="powershell")
                    elif isinstance(item, dict):
                        st.caption(t("Payload PowerShell codificado no decodificable: ", "Encoded PowerShell payload could not be decoded: ") + str(item.get("error", "")))
            correlation = evidence.get("correlation")
            if isinstance(correlation, dict) and isinstance(correlation.get("chain"), list):
                st.caption(t("Cadena correlacionada (mismo host, ventana de ", "Correlated chain (same host, ") + str(correlation.get("window_minutes", "")) + t(" min):", " min window):"))
                for step in correlation["chain"]:
                    if isinstance(step, dict):
                        step_event = step.get("event", {}) if isinstance(step.get("event", {}), dict) else {}
                        detail = step_event.get("destination_ip") or step_event.get("destination_hostname") or step_event.get("query_name") or step_event.get("image", "")
                        st.write(f"- {step.get('role', '')} · {t('registro', 'record')} {step.get('event_index', '')} · {detail}")
            ssh = evidence.get("ssh_brute_force")
            if isinstance(ssh, dict):
                st.caption(t("Patrón SSH (DH-011):", "SSH pattern (DH-011):"))
                st.write(f"- {ssh.get('attempts_in_window', '')} " + t("fallos en", "failures in") + f" {ssh.get('window_minutes', '')} min · {ssh.get('source_ip', '')} → {ssh.get('host', '')}")
                st.write(f"- {ssh.get('distinct_target_user_count', '')} " + t("usuario(s) objetivo", "target user(s)") + " · " + t("aceptación posterior: ", "later acceptance: ") + str(ssh.get("accepted_after_failures", False)))
                if ssh.get("timestamp_basis") != "timezone":
                    st.caption(t("Marcas sin año/zona (BSD/naive): solo se comparó la ventana relativa dentro del archivo.", "Timestamps without year/zone (BSD/naive): only the relative window inside the file was compared."))
            st.json(finding.get("evidence", {}), expanded=True)
        downloads(visible, "results")
        values = [item.value for item in st.session_state.dh_indicators]
        values.extend(value for item in findings for value in item.get('entity_values', []))
        enrichment_cache = st.session_state.setdefault('dh_osint_cache', {})
        for item in findings:
            evidence = item.get('evidence', {})
            if evidence.get('provider_id') in {'circl', 'ripe', 'abuseipdb'} and evidence.get('query'):
                cache_key = evidence['provider_id'] + ':' + evidence['query']
                if evidence['provider_id'] == 'abuseipdb':
                    context = evidence.get('context')
                    days = context.get('maxAgeInDays') if isinstance(context, dict) else None
                    if type(days) is not int or not 1 <= days <= 365:
                        continue
                    cache_key += f':days:{days}'
                enrichment_cache.setdefault(cache_key, item)
        render_enrichment(values, key='dh_osint', language=ui_language, on_finding=add_osint_finding)
    with st.expander(t("Historial local (20 ejecuciones como máximo)", "Local history (up to 20 runs)")):
        st.caption(t("Solo se conservan hallazgos, indicadores de entrada y evidencia minimizada. Los archivos originales permanecen en la sesión hasta cerrarla o descartarla. Borrar no garantiza eliminar copias de seguridad del sistema o de OneDrive.", "Only findings, input indicators and minimized evidence are retained. Original records remain in the session until it closes or you discard them. Deletion does not remove system or OneDrive backups."))
        try:
            runs = list_runs()
            if runs:
                labels = {row["id"]: f"{row['created_at']} · {row['label']} · {row['finding_count']}" for row in runs}
                run_id = st.selectbox(t("Ejecución guardada", "Saved run"), list(labels), format_func=lambda value: labels[value])
                if st.button(t("Cargar hallazgos guardados", "Load saved findings")):
                    bundle = load_bundle(json.dumps(get_run(run_id)))
                    chosen = next(row for row in runs if row["id"] == run_id)
                    st.session_state.update(dh_findings=bundle["findings"], dh_indicators=indicators_from_bundle(bundle), dh_events=[], dh_has_run=True, dh_label=chosen["label"], dh_status={"total_events": chosen["event_count"]})
                    st.session_state.pop('dh_osint_cache', None)
                    index_results(bundle)
                    st.rerun()
                confirm = st.checkbox(t("Confirmo borrar todo el historial local", "Confirm deleting all local history"))
                keep_current_index = st.checkbox(t('Conservar en el índice los hallazgos de la sesión actual', 'Keep current session findings in the index'), value=True, key='dh_keep_current_index')
                if st.button(t("Borrar historial", "Delete history"), disabled=not confirm):
                    keep_ids = [item['id'] for item in st.session_state.dh_findings] if keep_current_index else []
                    clear_history_and_index(keep_ids)
                    st.rerun()
            else:
                st.write(t("Sin ejecuciones guardadas.", "No saved runs."))
        except (OSError, sqlite3.Error, ValueError) as exc:
            st.warning(str(exc))
    if st.button(t("Descartar datos y resultados de esta sesión", "Discard this session's data and results")):
        for key in ("dh_events", "dh_findings", "dh_indicators"):
            st.session_state[key] = []
        st.session_state.update(dh_has_run=False, dh_status={}, dh_label="", dh_indicator_text="", dh_warnings=[])
        st.rerun()

elif page == "exchange":
    st.subheader(t("Intercambio con Hunter Suite", "Exchange with Hunter Suite"))
    st.write(t("Importa hunter.bundle/v1 de InfoHunter, APTHunter u otra app de la suite. Se extraen dominios, IP y hashes de entities y entity_values; no se ejecutan reglas ni instrucciones del paquete.", "Import hunter.bundle/v1 from InfoHunter, APTHunter or another suite app. Domains, IPs and hashes are extracted from entities and entity_values; bundle rules and instructions are never executed."))
    bundle_file = st.file_uploader(t("Paquete de indicadores", "Indicator bundle"), type=["json"], key="dh_bundle_upload")
    if st.button(t("Importar indicadores", "Import indicators"), disabled=bundle_file is None):
        try:
            bundle = load_bundle(bundle_file.getvalue())
            indicators = indicators_from_bundle(bundle)
            existing, _ = parse_indicators(st.session_state.dh_indicator_text)
            merged = sorted(set(existing) | set(indicators))
            if len(merged) > MAX_INDICATORS:
                raise ValueError(t("Máximo 2.000 indicadores.", "Maximum 2,000 indicators."))
            st.session_state.dh_indicator_text = "\n".join(item.value for item in merged)
            st.success(t("Indicadores válidos importados: ", "Valid indicators imported: ") + str(len(indicators)))
            if not indicators:
                st.warning(t("El paquete es válido pero no contiene dominios, IP o hashes compatibles.", "The bundle is valid but contains no supported domains, IPs or hashes."))
        except (ValueError, TypeError) as exc:
            st.error(str(exc))
    st.divider()
    st.write(t("Exportar la ejecución actual completa", "Export the complete current run"))
    if st.session_state.dh_has_run:
        downloads(st.session_state.dh_findings, "exchange")
    else:
        st.info(t("Primero ejecuta un análisis.", "Run an analysis first."))
    st.caption(t("El formato común utiliza schema, producer, exported_at, findings y entities. CaseHunter puede usar los hallazgos para construir un caso y conservar su explicación.", "The common format uses schema, producer, exported_at, findings and entities. CaseHunter can use these findings to build a case while retaining their explanation."))
render_brand_footer("DetectionHunter")
