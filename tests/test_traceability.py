"""Traceability must resolve to actual definitions and rejection tests."""
import copy
import importlib
import json
from pathlib import Path
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT / 'scripts'))


class TraceabilityTests(unittest.TestCase):
    def setUp(self):
        self.checker = importlib.import_module('check_traceability')
        self.data = json.loads((ROOT / 'docs/traceability.json').read_text())

    def test_current_map_and_generated_view_are_consistent(self):
        self.assertEqual(self.checker.check(ROOT, self.data), [])
        self.assertEqual((ROOT / 'docs/TRACEABILITY.md').read_text(), self.checker.render(self.data))

    def test_missing_file_symbol_and_duplicate_claim_are_rejected(self):
        for change in ('file', 'symbol', 'duplicate'):
            data = copy.deepcopy(self.data)
            if change == 'file':
                data['claims'][0]['definition']['path'] = 'missing.md'
            elif change == 'symbol':
                data['claims'][0]['implementation']['symbol'] = 'no_such_function'
            else:
                data['claims'].append(copy.deepcopy(data['claims'][0]))
            self.assertTrue(self.checker.check(ROOT, data), change)

    def test_stale_orientation_claims_are_removed(self):
        agents = (ROOT / 'AGENTS.md').read_text()
        self.assertNotIn('upstream sources at `@main`', agents)
        self.assertNotIn('one host on one day', (ROOT / 'README.md').read_text())
        self.assertNotIn('**One model, one host, one day.**', (ROOT / 'docs/VALIDATION.md').read_text())

    def test_secret_like_or_escaping_references_are_rejected(self):
        for path in ('.env', '../outside.md', 'docs/credentials.md'):
            data = copy.deepcopy(self.data)
            data['claims'][0]['definition']['path'] = path
            self.assertTrue(self.checker.check(ROOT, data), path)
