"""Explicit provenance and check states preserve the meaning of evidence."""
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).parent))
import test_scenarios as support

g = support.grader


def document_v2():
    doc = support.references()['s01-sync-client']
    doc['schema_version'] = 2
    for finding in doc['findings']:
        finding.pop('negative_test', None)
        finding['evidence_record'] = {
            name: {'provenance': 'unknown', 'detail': 'Not checked in this synthetic example.', 'sources': []}
            for name in ('presence', 'reachability', 'mitigations', 'uncertainty')}
        finding['verification_checks'] = [
            {'kind': 'negative', 'status': 'proposed', 'provenance': 'none', 'evidence': 'Reject an untrusted certificate.'}]
    return doc


class FindingsV2Tests(unittest.TestCase):
    def test_v2_validates_and_v1_remains_accepted(self):
        self.assertEqual(g.validate_findings(document_v2()), [])
        self.assertEqual(g.validate_findings(support.references()['s01-sync-client']), [])

    def test_proposed_test_is_not_an_observed_pass(self):
        doc = document_v2()
        check = doc['findings'][0]['verification_checks'][0]
        check['provenance'] = 'observed'
        self.assertTrue(g.validate_findings(doc))
        check.update(status='passed', provenance='none')
        self.assertTrue(g.validate_findings(doc))
        check.update(status='passed', provenance='observed')
        self.assertEqual(g.validate_findings(doc), [])

    def test_every_evidence_dimension_and_source_is_explicit(self):
        for dimension in ('presence', 'reachability', 'mitigations', 'uncertainty'):
            doc = document_v2()
            del doc['findings'][0]['evidence_record'][dimension]
            self.assertTrue(g.validate_findings(doc))
        doc = document_v2()
        doc['findings'][0]['evidence_record']['presence']['provenance'] = 'observed'
        self.assertTrue(g.validate_findings(doc))
        doc['findings'][0]['evidence_record']['presence']['sources'] = ['settings.json:1']
        self.assertEqual(g.validate_findings(doc), [])

    def test_unknown_check_state_and_legacy_boolean_are_rejected(self):
        doc = document_v2()
        doc['findings'][0]['verification_checks'][0]['status'] = 'probably passed'
        self.assertTrue(g.validate_findings(doc))
        doc = document_v2()
        doc['findings'][0]['negative_test'] = True
        self.assertTrue(g.validate_findings(doc))

    def test_grading_accepts_specified_test_without_claiming_execution(self):
        doc = document_v2()
        key = g.load_key(doc['scenario'], support.KEYS)
        self.assertEqual(g.grade(doc, key).failed, [])
        doc['findings'][0]['verification_checks'] = []
        self.assertTrue(g.grade(doc, key).failed)

    def test_render_uses_same_evidence_and_verification_records(self):
        doc = document_v2()
        rendered = g.render_findings(doc)
        self.assertIn('negative: proposed (none)', rendered)
        self.assertIn('reachability: unknown', rendered)
        self.assertIn(doc['plain_summary'], rendered)
        self.assertNotIn('negative: passed', rendered)
        with self.assertRaises(g.SchemaError):
            g.render_findings({'schema_version': 2})

    def test_v2_template_and_printed_schema_agree(self):
        doc = json.loads((support.ROOT / 'examples/findings-template-v2.json').read_text())
        self.assertEqual(g.validate_findings(doc), [])
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(g.main(['--schema', '--schema-version', '2']), 0)
        self.assertIn('schema version 2', output.getvalue())
        self.assertNotIn('negative_test   optional', output.getvalue())
