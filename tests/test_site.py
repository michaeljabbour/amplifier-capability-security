"""Site build and check boundaries.

Every test works on a temporary copy of this checkout, so the repository's own
_site/ directory is never created, changed or removed by the tests.
"""
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
IGNORE = shutil.ignore_patterns("_site", ".git", "__pycache__", ".worktrees", ".scratch", ".venv", ".private", "*.zip", ".env*")


def run(script: Path, *arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(script), *arguments], capture_output=True, text=True, timeout=120)


class SiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="security-remediation-site-test-")
        cls.addClassCleanup(cls.temp.cleanup)
        base = Path(cls.temp.name).resolve()
        cls.base = base
        cls.checkout = base / "checkout"
        shutil.copytree(ROOT, cls.checkout, ignore=IGNORE)
        cls.build_script = cls.checkout / "scripts/build.py"
        cls.check_script = cls.checkout / "scripts/check_site.py"
        cls.site = cls.checkout / "_site"
        built = run(cls.build_script)
        if built.returncode != 0:
            raise AssertionError("Baseline build failed: " + built.stderr)

    def mutated(self, name: str) -> Path:
        """A separate copy of the built site that a test may damage."""
        target = self.base / name
        shutil.copytree(self.site, target)
        self.addCleanup(shutil.rmtree, target, True)
        return target

    def fresh_checkout(self, name: str) -> Path:
        target = self.base / name
        shutil.copytree(self.checkout, target, ignore=IGNORE)
        self.addCleanup(shutil.rmtree, target, True)
        return target

    def test_build_passes_its_own_check(self):
        result = run(self.check_script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.site / "index.html").is_file())
        self.assertTrue((self.site / "guide.html").is_file())
        self.assertTrue((self.site / "security-remediation.zip").is_file())

    def test_output_has_no_absolute_or_remote_asset_paths(self):
        for page in ("index.html", "guide.html"):
            text = (self.site / page).read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"""(?:href|src)=["']/""", text), page + " has a root-relative link")
            self.assertIsNone(re.search(r"""(?:src|href)=["']https?://[^"']+\.(?:js|css|woff2?)""", text))

    def test_guide_follows_a_change_to_the_canonical_skill(self):
        checkout = self.fresh_checkout("changed-source")
        skill = checkout / "skills/security-remediation/SKILL.md"
        skill.write_text(skill.read_text(encoding="utf-8") + "\n## Sentinel section added by a test\n\nSentinel body text.\n", encoding="utf-8")
        self.assertEqual(run(checkout / "scripts/build.py").returncode, 0)
        guide = (checkout / "_site/guide.html").read_text(encoding="utf-8")
        self.assertIn(">Sentinel section added by a test</h", guide)
        self.assertIn("Sentinel body text.", guide)
        self.assertIn("Sentinel section added by a test", (checkout / "_site/index.html").read_text(encoding="utf-8"))
        self.assertEqual(run(checkout / "scripts/check_site.py").returncode, 0)
        # The earlier build is now stale against this source, and the check says so.
        stale = run(checkout / "scripts/check_site.py", "--output", str(self.site))
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn("Sentinel section added by a test", stale.stderr)

    def test_builder_refuses_a_symlinked_output_directory(self):
        checkout = self.fresh_checkout("symlinked-output")
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        self.addCleanup(shutil.rmtree, elsewhere, True)
        (elsewhere / "keep.txt").write_text("must survive\n", encoding="utf-8")
        os.symlink(elsewhere, checkout / "_site")
        result = run(checkout / "scripts/build.py")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlink", result.stderr)
        self.assertEqual(sorted(p.name for p in elsewhere.iterdir()), ["keep.txt"])
        self.assertTrue((checkout / "_site").is_symlink())

    def test_builder_refuses_an_output_path_outside_the_checkout(self):
        outside = self.base / "outside-output"
        result = run(self.build_script, "--output", str(outside))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("this checkout's _site directory", result.stderr)
        self.assertFalse(outside.exists())
        inside_but_wrong = run(self.build_script, "--output", str(self.checkout / "site"))
        self.assertNotEqual(inside_but_wrong.returncode, 0)
        self.assertTrue((self.checkout / "site/template.html").is_file())

    def test_checker_fails_when_a_canonical_heading_is_removed(self):
        site = self.mutated("missing-heading")
        guide = site / "guide.html"
        text = guide.read_text(encoding="utf-8")
        section = text.index('data-canonical-source="')
        headings = list(re.finditer(r"<(h[2-6]) id=\"[^\"]+\">(.*?)</\1>", text[section:]))
        self.assertGreater(len(headings), 1)
        victim = headings[len(headings) // 2]
        text = text[:section + victim.start()] + text[section + victim.end():]
        guide.write_text(text, encoding="utf-8")
        result = run(self.check_script, "--output", str(site))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("canonical heading missing", result.stderr)

    def test_checker_fails_when_a_remote_script_is_injected(self):
        site = self.mutated("remote-script")
        index = site / "index.html"
        text = index.read_text(encoding="utf-8")
        index.write_text(text.replace("</head>", '<script src="https://cdn.example.com/tracker.js"></script></head>', 1), encoding="utf-8")
        result = run(self.check_script, "--output", str(site))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("remote request from <script>: https://cdn.example.com/tracker.js", result.stderr)

    def test_checker_fails_when_the_download_is_altered(self):
        site = self.mutated("altered-zip")
        with open(site / "security-remediation.zip", "ab") as archive:
            archive.write(b"tampered")
        result = run(self.check_script, "--output", str(site))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("security-remediation.zip", result.stderr)

    def test_checker_fails_when_the_fictional_label_is_removed(self):
        site = self.mutated("unlabelled-example")
        index = site / "index.html"
        text = index.read_text(encoding="utf-8")
        changed = re.sub(r'<p class="example-label">.*?</p>', "", text, count=1)
        self.assertNotEqual(changed, text)
        index.write_text(changed, encoding="utf-8")
        result = run(self.check_script, "--output", str(site))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("fictional example must carry its label", result.stderr)

    def test_optional_docs_are_rendered_linked_and_checked_when_present(self):
        checkout = self.fresh_checkout("with-docs")
        (checkout / "docs").mkdir(exist_ok=True)
        (checkout / "docs/INSTALL.md").write_text(
            "# Install sentinel\n\n## Sentinel host path\n\nSee [validation](VALIDATION.md) and [scenario guide](../examples/README.md).\n", encoding="utf-8")
        (checkout / "docs/VALIDATION.md").write_text("# Validation sentinel\n\nWhat was checked.\n", encoding="utf-8")
        built = run(checkout / "scripts/build.py")
        self.assertEqual(built.returncode, 0, built.stderr)
        index = (checkout / "_site/index.html").read_text(encoding="utf-8")
        self.assertIn('href="install.html"', index)
        self.assertIn('href="validation.html"', index)
        page = (checkout / "_site/install.html").read_text(encoding="utf-8")
        self.assertIn(">Sentinel host path</h", page)
        self.assertIn('<a href="validation.html#validation">validation</a>', page)
        self.assertIn('href="examples/README.md"', page)
        checked = run(checkout / "scripts/check_site.py")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        text = index.replace('<a href="install.html">', '<a href="guide.html">')
        (checkout / "_site/index.html").write_text(text, encoding="utf-8")
        unlinked = run(checkout / "scripts/check_site.py")
        self.assertNotEqual(unlinked.returncode, 0)
        self.assertIn("does not link to install.html", unlinked.stderr)

    def test_renderer_names_what_it_did_not_find(self):
        spec = importlib.util.spec_from_file_location("site_build_under_test", self.build_script)
        if spec is None or spec.loader is None:
            self.fail("Could not load the builder module from scripts/build.py")
        build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(build)
        document = build.Document("# Title\n\n[in page](#title) [gone](#absent)\n", "docs/T.md", "t.html", "test", 1, set())
        self.assertIn('<a href="#test-title">in page</a>', document.html)
        self.assertNotIn('href="#absent"', document.html)
        with self.assertRaisesRegex(ValueError, "Expected a list item but found: 'plain text'"):
            document.listing(["plain text"], 0)
        with self.assertRaisesRegex(ValueError, "Unresolved site placeholder: MISSING"):
            build.fill("@@MISSING@@", {})

    def test_plain_language_examples_match_skill_rules_and_honesty(self):
        import json
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import grade_scenarios as grader
        finally:
            sys.path.remove(str(ROOT / "scripts"))
        workflow = (ROOT / "skills/security-remediation/references/workflow.md").read_text(encoding="utf-8")
        clean_block = workflow.split("**A clean result, written honestly**", 1)[1].split("**A situation beyond", 1)[0]
        clean_text = " ".join(line.lstrip("> ").strip() for line in clean_block.splitlines() if line.strip().startswith(">"))
        self.assertEqual(grader.long_sentences(clean_text, grader.DEFAULT_MAX_SENTENCE_WORDS), [], clean_text)

        before_block = workflow.split("### Say what you will look at before you start", 1)[1].split("### Ask for consent", 1)[0]
        self.assertNotIn("nothing from your project will be sent anywhere except", before_block)

        worked = workflow.split("**For a non-technical reader**", 1)[1].split("**For a technical reader**", 1)[0]
        self.assertNotIn("I would test for that before anything goes out", worked)

        site_cfg = json.loads((ROOT / "site/site.json").read_text(encoding="utf-8"))
        self.assertRegex(site_cfg["first_request"], r"(?i)ask.*before|approv")
        self.assertRegex(" ".join(site_cfg["example"]["plain"]), r"(?i)approv")
    def test_inline_rejects_protocol_relative_urls_and_token_smuggling(self):
        spec = importlib.util.spec_from_file_location("site_build_inline", self.build_script)
        build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(build)
        self.assertNotIn("href=", build.inline("[click](//evil.example/phish)"))
        self.assertEqual(build.inline("[a & b](javascript:alert)"), "a &amp; b")
        rendered = build.inline("`safe` and \x000\x00")
        self.assertEqual(rendered.count("<code>safe</code>"), 1)

    def test_checker_catches_placeholders_after_textarea_and_local_paths_in_published_markdown(self):
        site = self.mutated("footer-placeholder")
        guide = site / "guide.html"
        guide.write_text(guide.read_text(encoding="utf-8").replace("</body>", "<p>@@LEAKED@@</p></body>"), encoding="utf-8")
        result = run(self.check_script, "--output", str(site))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unresolved template placeholder", result.stderr)

        site2 = self.mutated("md-local-path")
        (site2 / "docs" / "PUBLIC-REVIEW.md").write_text("Leaked /Users/alice/secret\n", encoding="utf-8")
        result2 = run(self.check_script, "--output", str(site2))
        self.assertNotEqual(result2.returncode, 0)
        self.assertIn("contains a local filesystem path", result2.stderr)


if __name__ == "__main__":
    unittest.main()
