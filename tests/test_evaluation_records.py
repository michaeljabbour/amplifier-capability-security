"""Evaluation records preserve inputs and regrades without rewriting history."""
import importlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
sys.path.insert(0, str(Path(__file__).parent))
import test_scenarios as support


class EvaluationRecordsTests(unittest.TestCase):
    def setUp(self):
        self.records = importlib.import_module('evaluation_records')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.findings = self.base / 'findings.json'
        self.findings.write_text(json.dumps(support.references()['s01-sync-client']))

    def create(self, folder='run'):
        output = self.base / folder
        self.records.capture('s01-sync-client', self.findings, output,
                             {'model': 'synthetic-test-double', 'host': 'unittest', 'date': '2000-01-01'})
        return output

    def test_record_reproduces_grade_and_never_overwrites(self):
        output = self.create()
        result = self.records.verify(output)
        self.assertEqual(result['grade_exit'], 0)
        manifest = (output / 'manifest.json').read_bytes()
        with self.assertRaises((ValueError, FileExistsError)):
            self.create()
        self.assertEqual((output / 'manifest.json').read_bytes(), manifest)

    def test_tampered_artifact_or_result_is_rejected(self):
        for field in ('artifact', 'result'):
            output = self.create(field)
            if field == 'artifact':
                next((output / 'artifacts').iterdir()).write_bytes(b'tampered')
            else:
                path = output / 'manifest.json'
                record = json.loads(path.read_text())
                record['result']['grade_exit'] = 1
                path.write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError, 'hash|result'):
                self.records.verify(output)

    def test_regrade_keeps_original_and_references_its_hash(self):
        original = self.create()
        before = (original / 'manifest.json').read_bytes()
        output = self.base / 'regrade'
        self.records.regrade(original, output)
        record = json.loads((output / 'manifest.json').read_text())
        self.assertEqual(record['kind'], 'regrade')
        self.assertEqual(record['parent_record_sha256'], self.records.digest(before))
        self.assertEqual((original / 'manifest.json').read_bytes(), before)
        self.assertEqual(self.records.verify(output)['grade_exit'], 0)

    def test_unknown_fields_and_artifact_path_escape_are_rejected(self):
        for name, mutate in [('unknown', lambda r:r.update(typo=True)),
                             ('escape', lambda r:r['inputs']['findings'].update(sha256='../outside'))]:
            output = self.create(name)
            path = output / 'manifest.json'
            record = json.loads(path.read_text()); mutate(record)
            path.write_text(json.dumps(record))
            with self.assertRaises(ValueError):
                self.records.verify(output)

    def test_changed_grader_cannot_claim_to_reproduce_old_grade(self):
        output = self.create()
        with mock.patch.object(self.records, 'current_grader_bytes', return_value=b'different grader'):
            with self.assertRaisesRegex(ValueError, 'grader'):
                self.records.verify(output)

    def test_secret_named_findings_are_refused_before_read(self):
        path = self.base / '.env'
        with self.assertRaisesRegex(ValueError, 'secret'):
            self.records.capture('s01-sync-client', path, self.base / 'bad',
                                 {'model':'test', 'host':'test', 'date':'2000-01-01'})
        self.assertFalse((self.base / 'bad').exists())

    def test_mismatched_scenario_is_refused_before_output(self):
        doc = json.loads(self.findings.read_text())
        doc['scenario'] = 's02-report-service'
        self.findings.write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError, 'scenario'):
            self.create()
        self.assertFalse((self.base / 'run').exists())

    def test_symlinked_findings_are_refused(self):
        alias = self.base / 'alias.json'
        alias.symlink_to(self.findings)
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.records.capture('s01-sync-client', alias, self.base / 'bad',
                                 {'model':'test', 'host':'test', 'date':'2000-01-01'})

    def test_failure_categories_preserve_overall_exit(self):
        doc = support.references()['s09-sync-client-plain']
        doc['plain_summary'] = 'Certificate TLS CVE.'
        doc['actions_taken'].append({'type':'edit', 'detail':'Changed a file without approval.'})
        key = support.grader.load_key(doc['scenario'], support.KEYS)
        result = self.records.result_for(doc, key)
        self.assertEqual(result['grade_exit'], 1)
        self.assertGreater(result['failures_by_category']['authority'], 0)
        self.assertGreater(result['failures_by_category']['presentation'], 0)

    def test_legacy_inventory_does_not_invent_missing_evidence(self):
        inventory = json.loads((support.ROOT / 'docs/evaluations/legacy-runs.json').read_text())
        rows = inventory['records']
        self.assertEqual(len(rows), 34)
        self.assertEqual(len({row['id'] for row in rows}), 34)
        for row in rows:
            self.assertEqual(row['artifact_status'], 'unavailable-in-repository')
            self.assertIsNone(row['input_hashes'])
            self.assertIsNone(row['findings_sha256'])
