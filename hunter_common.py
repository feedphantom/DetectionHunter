"""Compatibility shim: the shared contract now lives in hunter-shared.

Existing imports keep working during the migration; new code should
import from ``hunter_shared.common`` / ``hunter_shared.ui`` directly.
The suite branding helpers below stay local until ``hunter-shared``
ships them (they resolve ``assets/`` and ``VERSION`` next to this
file, i.e. in the tool checkout). The shim is removed once every
tool imports the package directly.
"""
import os

from hunter_shared.common import (  # noqa: F401
    MAX_BUNDLE_BYTES,
    MAX_FINDINGS,
    SCHEMA,
    SEVERITIES,
    SUITE_APPS,
    load_bundle,
    make_bundle,
    safe_web_url,
    utc_now,
)
from hunter_shared.ui import t  # noqa: F401

# --- Suite branding (improvement 1/2): one visual system for all seven apps.
# Each repository ships only its own assets/<slug>-icon.svg; the accent and
# letter differ per tool, the shape (rounded square + crosshair) is shared.
BRAND = {
    "HunterSuite": {"slug": "huntersuite", "accent": "#ff4b62"},
    "APTHunter": {"slug": "apthunter", "accent": "#a78bfa"},
    "InfoHunter": {"slug": "infohunter", "accent": "#38bdf8"},
    "WatchHunter": {"slug": "watchhunter", "accent": "#fbbf24"},
    "DetectionHunter": {"slug": "detectionhunter", "accent": "#34d399"},
    "CaseHunter": {"slug": "casehunter", "accent": "#fb7185"},
    "ReverseHunter": {"slug": "reversehunter", "accent": "#f97316"},
}
SUITE_URL = "https://github.com/feedphantom/HunterSuite"


def brand_icon_path(name: str):
    """Path to this app's SVG icon, or None when the asset is missing."""
    from pathlib import Path
    brand = BRAND.get(name)
    if not brand:
        return None
    path = Path(__file__).resolve().parent / "assets" / f"{brand['slug']}-icon.svg"
    return path if path.is_file() else None


def app_version() -> str:
    """Version from the VERSION file next to this module ('' if unreadable)."""
    from pathlib import Path
    try:
        return (Path(__file__).resolve().parent / "VERSION").read_text(
            encoding="utf-8").strip()
    except OSError:
        return ""


def brand_css(name: str) -> str:
    accent = BRAND.get(name, {}).get("accent", "#ff4b62")
    return f"""<style>
      .block-container {{max-width:1450px;padding-top:4.25rem;padding-bottom:3rem;}}
      h1 {{letter-spacing:-.04em;}} h2 {{letter-spacing:-.02em;}}
      [data-testid="stMetric"] {{background:#25262f;border:1px solid #34363f;
        border-top:3px solid {accent};padding:1rem 1.15rem;border-radius:.85rem;}}
      [data-testid="stMetricLabel"],[data-testid="stMetricValue"] {{color:#f5f7fb!important;}}
      [data-testid="stMetricLabel"] {{font-size:.9rem;}}
      [data-testid="stSidebar"] [role="radiogroup"] {{gap:.15rem;}}
      [data-testid="stSidebar"] [data-testid="stRadio"] label {{border-radius:.5rem;padding:.3rem .5rem;}}
      [data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) {{
        background:rgba(248,75,92,.14);outline:1px solid rgba(248,75,92,.5);}}
      .hunter-eyebrow {{color:{accent};font-size:.78rem;letter-spacing:.15em;font-weight:650;}}
      .hunter-footer {{color:#9aa3b2;font-size:.82rem;border-top:1px solid #34363f;
        padding-top:.8rem;margin-top:2rem;}}
      @media(max-width:640px) {{.block-container{{padding:1rem .8rem 2rem;}}}}
    </style>"""


def render_brand_header(name: str, subtitle: str) -> None:
    """Common header: eyebrow, title, subtitle, version + suite link."""
    import streamlit as st
    version = app_version()
    st.markdown('<div class="hunter-eyebrow">HUNTER SUITE / LOCAL WORKSPACE</div>',
                unsafe_allow_html=True)
    st.title(name)
    if subtitle:
        st.caption(subtitle)
    meta = f"v{version} · " if version else ""
    st.caption(meta + t("Parte de la suite Hunter (siete herramientas locales).",
                        "Part of the Hunter suite (seven local-first tools).")
               + f" [HunterSuite]({SUITE_URL})")


def render_brand_footer(name: str) -> None:
    """Common footer. Call once at the end of the page."""
    import streamlit as st
    version = app_version()
    label = f"{name} v{version}" if version else name
    st.markdown(
        '<div class="hunter-footer">' + label + " · Hunter Suite · "
        + t("local-first · sin atribución automática · los datos de la demo son sintéticos",
            "local-first · no automatic attribution · demo data is synthetic")
        + "</div>", unsafe_allow_html=True)


def setup_page(name: str, subtitle: str, icon: str = "🔎") -> None:
    import streamlit as st

    # Trust the operating system CA store, including managed Windows roots.
    # TLS certificate validation stays enabled for every provider.
    import truststore
    truststore.inject_into_ssl()
    icon_path = brand_icon_path(name)
    st.set_page_config(page_title=f"{name} · Hunter Suite",
                       page_icon=str(icon_path) if icon_path else icon,
                       layout="wide", initial_sidebar_state="expanded")
    st.markdown(brand_css(name), unsafe_allow_html=True)
    st.sidebar.selectbox("🌐 Idioma / Language", ["es", "en"], key="ui_language",
                         format_func=lambda value: "Español" if value == "es" else "English")
    if icon_path:
        st.sidebar.image(str(icon_path), width=56)
    st.sidebar.title(name)
    version = app_version()
    st.sidebar.caption("Hunter Suite" + (f" · v{version}" if version else "") + " · "
                       + t("Espacio local de inteligencia", "Local intelligence workspace"))
    st.sidebar.divider()
    with st.sidebar.expander(t("Aplicaciones de la suite", "Suite applications")):
        for app, port in [("HunterSuite", 8500), ("APTHunter", 8501), ("InfoHunter", 8504), ("WatchHunter", 8510),
                          ("DetectionHunter", 8511), ("CaseHunter", 8512), ("ReverseHunter", 8513)]:
            if app != name:
                url = safe_web_url(os.environ.get(f"{app.upper()}_URL", f"http://localhost:{port}"))
                if url:
                    st.link_button(app, url, use_container_width=True)
        st.caption(t("Abre cada aplicación antes de seguir su enlace.", "Start each application before following its link."))
    st.sidebar.caption(t("local-first · datos sintéticos en la demo",
                         "local-first · synthetic demo data"))
    render_brand_header(name, subtitle)

__all__ = [
    "SCHEMA", "MAX_BUNDLE_BYTES", "MAX_FINDINGS", "SEVERITIES", "SUITE_APPS",
    "utc_now", "safe_web_url", "load_bundle", "make_bundle",
    "t", "BRAND", "SUITE_URL", "brand_icon_path", "app_version",
    "brand_css", "render_brand_header", "render_brand_footer", "setup_page",
]
