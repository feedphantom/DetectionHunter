import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detectionhunter.history import list_runs, save_run
from detectionhunter.workspace import clear_history_and_index
from hunter_common import make_bundle
import hunter_bridge as bridge


class WorkspaceTests(unittest.TestCase):
    def test_history_deletion_removes_its_index_and_can_keep_current_findings(self):
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, {'DETECTIONHUNTER_DATA_DIR': temporary, 'HUNTER_SUITE_DIR': str(Path(temporary) / 'suite')}):
            bundle = make_bundle('DetectionHunter', [{'id': 'old', 'title': 'Saved run'}, {'id': 'current', 'title': 'Current session'}])
            save_run('Synthetic test run', 2, bundle)
            bridge.index_bundle(bundle)
            bridge.index_bundle(make_bundle('CaseHunter', [{'id': 'imported-copy', 'title': 'Case evidence'}]), case_id='case')
            self.assertEqual(clear_history_and_index(keep_ids=['current']), 1)
            self.assertEqual(list_runs(), [])
            self.assertEqual({row['id'] for row in bridge.search_index('', ['DetectionHunter'])}, {'current'})
            self.assertTrue(bridge.search_index('Case evidence', ['CaseHunter']))
            save_run('Current saved', 1, make_bundle('DetectionHunter', [{'id': 'current', 'title': 'Current session'}]))
            self.assertEqual(clear_history_and_index(), 1)
            self.assertEqual(bridge.search_index('', ['DetectionHunter']), [])


if __name__ == '__main__':
    unittest.main()
