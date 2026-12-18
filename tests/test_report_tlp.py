"""Synthetic, offline tests for the detection report and TLP exports."""
import base64
import io
import json
import re
import unittest
import zipfile
import zlib
from pathlib import Path

from detectionhunter.engine import analyze, bundle_bytes
from detectionhunter.indicators import parse_indicators
from detectionhunter.ingest import parse_events
from detectionhunter.report import export_html, export_pdf
from detectionhunter.sigma import sigma_rules, sigma_zip
from detectionhunter.tlp import normalize_tlp
from hunter_common import load_bundle

BASE = Path(__file__).resolve().parent.parent


def pdf_text(data: bytes) -> str:
    chunks = [data.decode("latin-1", "ignore")]
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        raw = match.group(1).strip()
        for candidate in (raw, None):
            try:
                if candidate is None:
                    candidate = base64.a85decode(raw, adobe=True)
                chunks.append(zlib.decompress(candidate)
                              .decode("latin-1", "ignore"))
                break
            except (zlib.error, ValueError):
                continue
    text = "\n".join(chunks)
    text = re.sub(r"\)\s*-?\d+(?:\.\d+)?\s*\(", "", text)
    return text.replace("\\(", "(").replace("\\)", ")")


class ReportTlpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        events = parse_events(
            (BASE / "examples" / "demo.jsonl").read_bytes(), "demo.jsonl")
        cls.indicators, _ = parse_indicators(
            (BASE / "examples" / "indicators.txt").read_text(
                encoding="utf-8"))
        cls.findings = analyze(events, cls.indicators, None)
        assert cls.findings

    def test_pdf_spanish_tlp_hypotheses_sigma(self):
        pdf = export_pdf(self.findings, label="Demo offline",
                         indicators=self.indicators, language="es",
                         tlp="TLP:AMBER",
                         generated_at="2026-12-18T09:00:00+00:00")
        self.assertTrue(pdf.startswith(b"%PDF-"))
        text = pdf_text(pdf)
        for needle in ("TLP:AMBER", "Resumen ejecutivo", "Sin verificar",
                       "Borradores Sigma", "Limitaciones"):
            self.assertIn(needle, text)
        self.assertIn(b"Keywords (TLP:AMBER", pdf)

    def test_html_english_tlp_and_escaping(self):
        findings = [dict(self.findings[0],
                         title="<script>alert(1)</script>",
                         title_en="<script>alert(1)</script>")]
        html = export_html(findings, label="Demo", language="en",
                           tlp="TLP:RED").decode("utf-8")
        self.assertIn('content="TLP:RED"', html)
        self.assertIn("Unverified", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_bundle_and_sigma_carry_tlp(self):
        bundle = json.loads(bundle_bytes(self.findings, self.indicators,
                                         tlp="TLP:GREEN"))
        self.assertEqual(bundle["tlp"], "TLP:GREEN")
        self.assertEqual(load_bundle(json.dumps(bundle))["tlp"],
                         "TLP:GREEN")
        rules = sigma_rules(self.findings, tlp="TLP:GREEN")
        if rules:
            self.assertTrue(rules[0].yaml_text.startswith("# TLP:GREEN"))
        with zipfile.ZipFile(io.BytesIO(
                sigma_zip(self.findings, tlp="TLP:GREEN"))) as archive:
            readme = archive.read("README.txt").decode("utf-8")
        self.assertIn("Classification: TLP:GREEN", readme)

    def test_normalize_tlp_rejects_unknown(self):
        with self.assertRaises(ValueError):
            normalize_tlp("TLP:PURPLE")


if __name__ == "__main__":
    unittest.main()
