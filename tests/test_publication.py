"""Only reviewed documents are published, and their local link targets exist."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).parent))
import test_site as support
run = support.run


class PublicationTests(unittest.TestCase):
    setUpClass = classmethod(support.SiteTests.setUpClass.__func__)
    mutated = support.SiteTests.mutated
    fresh_checkout = support.SiteTests.fresh_checkout

    def test_unlisted_draft_is_not_published(self):
        checkout = self.fresh_checkout('draft-doc')
        (checkout / 'docs/draft.md').write_text('Unpublished draft sentinel.\n')
        self.assertEqual(run(checkout / 'scripts/build.py').returncode, 0)
        self.assertFalse((checkout / '_site/docs/draft.md').exists())

    def test_published_validation_link_has_a_target(self):
        self.assertTrue((self.site / 'examples/README.md').is_file())

    def test_checker_rejects_missing_markdown_link_target(self):
        site = self.mutated('missing-md-target')
        (site / 'docs/VALIDATION.md').write_text('[Missing](missing-guide.md)\n')
        result = run(self.check_script, '--output', str(site))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing-guide.md', result.stderr)

    def test_checker_rejects_extra_published_markdown(self):
        site = self.mutated('extra-md')
        (site / 'docs/draft.md').write_text('Not on the publication list.\n')
        result = run(self.check_script, '--output', str(site))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('publication', result.stderr)

    def test_manifest_rejects_missing_escaping_and_secret_like_paths(self):
        for index, name in enumerate(['docs/missing.md', '../outside.md', 'docs/credentials.md']):
            with self.subTest(name=name):
                checkout = self.fresh_checkout('bad-manifest-' + str(index))
                (checkout / 'site/publication.json').write_text(json.dumps({'schema_version': 1, 'documents': [name]}))
                result = run(checkout / 'scripts/build.py')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('publication', result.stderr.lower())

    def test_manifest_rejects_symlinked_documents(self):
        checkout = self.fresh_checkout('symlink-doc')
        path = checkout / 'docs/INSTALL.md'
        path.unlink()
        path.symlink_to(checkout / 'docs/VALIDATION.md')
        result = run(checkout / 'scripts/build.py')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('symlink', result.stderr)
