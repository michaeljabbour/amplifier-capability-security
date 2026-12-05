"""Machines and publication must run the same complete check as contributors."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import smoke_amplifier


class VerificationEntrypoints(unittest.TestCase):
    def test_metadata_advertises_complete_check(self):
        self.assertEqual(json.loads((ROOT / 'project.json').read_text())['check'], 'make check')

    def test_ci_and_pages_use_same_check_with_python_selected(self):
        for name in ('check.yml', 'pages.yml'):
            workflow = smoke_amplifier.parse_yaml((ROOT / '.github/workflows' / name).read_text())
            jobs = workflow['jobs']
            job = jobs['check' if name == 'check.yml' else 'build']
            steps = job['steps']
            checks = [i for i, step in enumerate(steps) if step.get('run', '').strip() == 'make check']
            self.assertEqual(len(checks), 1, name)
            self.assertTrue(any(step.get('uses', '').startswith('actions/setup-python@') for step in steps[:checks[0]]))
            self.assertFalse(steps[checks[0]].get('continue-on-error', False))
            uploads = [i for i, step in enumerate(steps) if step.get('uses', '').startswith('actions/upload-pages-artifact@')]
            if uploads:
                self.assertGreater(uploads[0], checks[0])
                self.assertNotIn('if', steps[uploads[0]])

    def test_failing_tests_stop_canonical_check(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            shutil.copyfile(ROOT / 'Makefile', root / 'Makefile')
            runner = root / 'python3'
            runner.write_text('#!/bin/sh\ncase "$*" in\n  *unittest*) exit 7 ;;\n  *scripts/check.py*) touch wrongly-continued ;;\nesac\nexit 0\n')
            runner.chmod(0o755)
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ['PATH'])
            result = subprocess.run(['make', 'check'], cwd=root, env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / 'wrongly-continued').exists())
