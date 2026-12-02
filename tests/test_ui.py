import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest


class AppFlowTests(unittest.TestCase):
    def test_demo_navigation_and_language(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"DETECTIONHUNTER_DATA_DIR": directory, 'HUNTER_SUITE_DIR': str(Path(directory) / 'suite')}):
            app = AppTest.from_file(str(Path(__file__).resolve().parent.parent / "app.py"), default_timeout=20).run()
            self.assertFalse(app.exception)
            app.button[0].click().run()
            self.assertFalse(app.exception)
            self.assertEqual(len(app.session_state["dh_findings"]), 12)
            for page in ("results", "library", "exchange", "analysis"):
                app.sidebar.radio[0].set_value(page).run()
                self.assertFalse(app.exception, page)
            self.assertIn("203.0.113.42", app.text_area[0].value)
            app.sidebar.selectbox[0].set_value("en").run()
            self.assertFalse(app.exception)
            self.assertTrue(any("Analyze a local export" in item.value for item in app.subheader))


if __name__ == "__main__":
    unittest.main()
