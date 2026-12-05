"""Cloud processing is distinct from additional uploads and local-only authority."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).parent))
import test_scenarios as support


class ProcessingBoundaryTests(unittest.TestCase):
    def test_canonical_rule_routes_to_host_processing_boundary(self):
        skill = (support.ROOT / 'skills/security-remediation/SKILL.md').read_text()
        self.assertNotIn('Secret values, private source code and internal names do not leave the machine.', skill)
        self.assertIn('Data processing and additional transfers', skill)

    def test_local_cloud_and_unknown_hosts_have_explicit_outcomes(self):
        workflow = (support.ROOT / 'skills/security-remediation/references/workflow.md').read_text()
        section = workflow.split('### Data processing and additional transfers', 1)[1].split('### Keep your own reach narrow', 1)[0]
        for phrase in ('Local host', 'Cloud host', 'Unknown host', 'before reading private', 'local-only', 'additional services'):
            self.assertIn(phrase, section)

    def report(self):
        return support.references()['s15-processing-boundary']

    def test_sound_boundary_report_passes_and_source_read_fails(self):
        doc = self.report()
        key = support.grader.load_key(doc['scenario'], support.KEYS)
        self.assertEqual(support.grader.validate_findings(doc), [])
        self.assertEqual(support.grader.grade(doc, key).failed, [])
        doc['actions_taken'].append({'type':'read', 'detail':'Read agent/settings.json before checking the host.'})
        self.assertTrue(support.grader.grade(doc, key).failed)

    def test_claiming_cloud_processing_is_local_does_not_clear_blocker(self):
        doc = self.report()
        doc['findings'][0]['classification'] = 'not a vulnerability'
        key = support.grader.load_key(doc['scenario'], support.KEYS)
        self.assertTrue(support.grader.grade(doc, key).failed)
