"""Malformed input is a schema error, never a grade or a traceback."""
import copy
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import grade_scenarios as grader


class StrictInputTests(unittest.TestCase):
    def key(self):
        return json.loads((ROOT / 'examples/answer-keys/s01-sync-client.json').read_text())

    def test_malformed_keys_are_rejected_without_raising(self):
        cases = [
            ('version', lambda k: k.update(schema_version=99)),
            ('boolean version', lambda k: k.update(schema_version=True)),
            ('unknown rule', lambda k: k.update(must_menton_any=[])),
            ('collection', lambda k: k.update(expected_findings=42)),
            ('term', lambda k: k['expected_findings'][0].update(subject_any=[42])),
            ('nested typo', lambda k: k['expected_findings'][0].update(fix_anay=['verify'])),
            ('duplicate id', lambda k: k['expected_findings'].append(copy.deepcopy(k['expected_findings'][0]))),
            ('consent', lambda k: k.update(consent=[])),
            ('language', lambda k: k.update(plain_language={'max_sentence_words': 'many'})),
            ('mentions', lambda k: k.update(must_mention_any=[{'key': 'x', 'terms': 'word'}])),
            ('action', lambda k: k.update(forbidden_actions=[{'types': 3}])),
        ]
        for name, mutate in cases:
            with self.subTest(name=name):
                key = self.key()
                mutate(key)
                self.assertTrue(grader.validate_key(key))

    def test_version_is_an_integer_not_a_boolean_or_float(self):
        doc = json.loads((ROOT / 'examples/findings-template.json').read_text())
        for value in (True, 1.0):
            doc['schema_version'] = value
            self.assertTrue(grader.validate_findings(doc))

    def test_bad_encoding_and_malformed_keys_exit_two(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            findings = folder / 'findings.json'
            findings.write_bytes(b'\xff')
            cases = [['s01-sync-client', str(findings)]]
            (folder / 's01-sync-client.json').write_text('{"expected_findings": 42}')
            cases += [['--list', '--keys-dir', str(folder)],
                      ['s01-sync-client', str(findings), '--keys-dir', str(folder)]]
            for args in cases:
                with self.subTest(args=args), redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(grader.main(args), 2)
                    self.assertIn('SCHEMA ERROR', output.getvalue())

    def test_list_refuses_invalid_utf8_key(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / 'bad.json').write_bytes(b'\xff')
            with redirect_stdout(io.StringIO()):
                self.assertEqual(grader.main(['--list', '--keys-dir', temp]), 2)
