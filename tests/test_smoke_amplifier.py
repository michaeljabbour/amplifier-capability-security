"""The offline bundle/behavior/recipe smoke check, including the cases it must reject."""
import io
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import smoke_amplifier as smoke  # noqa: E402

OWNED = ["recipes", "examples", "docs/VALIDATION.md", "docs/INSTALL.md", "bundle.md", "behaviors/security.yaml",
         "scripts/smoke_amplifier.py", "scripts/grade_scenarios.py", "tests/test_recipes.py",
         "tests/test_scenarios.py", "tests/test_smoke_amplifier.py"]


def run(root):
    check = smoke.Smoke(Path(root))
    check.run(cli=False)
    return check


class TempCheckout(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "checkout"
        self.root.mkdir()
        shutil.copy(ROOT / "bundle.md", self.root / "bundle.md")
        for folder in ("behaviors", "recipes"):
            shutil.copytree(ROOT / folder, self.root / folder)
        skill = self.root / "skills" / "security-remediation"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("---\nname: security-remediation\ndescription: test double\n---\n\nBody.\n", encoding="utf-8")

    def edit(self, relative, old, new):
        path = self.root / relative
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new), encoding="utf-8")

    def failures(self):
        return [f"{check} -- {detail}" for _, check, detail in run(self.root).failures]

    def assertFails(self, pattern):
        failures = self.failures()
        self.assertTrue(any(re.search(pattern, line) for line in failures), failures)


class SmokeTests(TempCheckout):
    def test_real_checkout_and_untouched_copy_pass(self):
        self.assertEqual(run(ROOT).failures, [])
        self.assertEqual(self.failures(), [])

    def test_namespace_is_renamed_consistently(self):
        bundle = (ROOT / "bundle.md").read_text(encoding="utf-8")
        behavior = (ROOT / "behaviors" / "security.yaml").read_text(encoding="utf-8")
        self.assertIn("name: security-remediation\n", bundle)
        self.assertIn("- bundle: security-remediation:behaviors/security\n", bundle)
        self.assertIn('"@security-remediation:skills"', behavior)
        self.assertNotRegex(bundle + behavior, r"(?<![\w-])security:")
        self.assertNotIn("@security:", bundle + behavior)

    def test_body_mention_with_no_matching_include_fails(self):
        self.edit("bundle.md", "  - bundle: git+https://github.com/microsoft/amplifier-foundation@f67e7093b240b3fb715b9602664ad604177ab80d#subdirectory=bundles/anchors/bundle.md\n", "")
        self.assertFails(r"@anchors:context/system\.md has a matching include")

    def test_body_mention_of_unknown_namespace_fails(self):
        self.edit("bundle.md", "@anchors:context/system.md", "@anchors:context/system.md\n\n@elsewhere:context/extra.md")
        self.assertFails(r"@elsewhere:context/extra\.md has a matching include")

    def test_own_namespace_mention_must_exist(self):
        self.edit("bundle.md", "@anchors:context/system.md", "@security-remediation:context/missing.md")
        self.assertFails(r"@security-remediation:context/missing\.md exists in this checkout")

    def test_include_path_that_does_not_exist_fails(self):
        self.edit("bundle.md", "security-remediation:behaviors/security", "security-remediation:behaviors/absent")
        self.assertFails(r"includes\[1\] resolves to a file")

    def test_old_generic_namespace_fails(self):
        self.edit("bundle.md", "name: security-remediation", "name: security")
        self.assertFails(r"collision-prone")

    def test_unlisted_external_source_fails(self):
        self.edit("behaviors/security.yaml", "microsoft/amplifier-bundle-recipes@49dbbb38c1b80eb92ecc6a635d874ff4f41be42d", "someone-else/amplifier-bundle-recipes@49dbbb38c1b80eb92ecc6a635d874ff4f41be42d")
        self.assertFails(r"tools\[1\]: external source is on the accepted list")

    def test_behavior_without_recipe_support_or_with_wrong_skill_namespace_fails(self):
        self.edit("behaviors/security.yaml", '"@security-remediation:skills"', '"@security:skills"')
        self.assertFails(r"tool-skills reads @security-remediation:skills")
        text = (self.root / "behaviors/security.yaml").read_text(encoding="utf-8")
        (self.root / "behaviors/security.yaml").write_text(text.split("  - module: tool-recipes")[0], encoding="utf-8")
        self.assertFails(r"mounts tool-recipes")

    def test_behavior_that_sets_session_fails(self):
        with (self.root / "behaviors/security.yaml").open("a", encoding="utf-8") as handle:
            handle.write("\nsession:\n  orchestrator: loop\n")
        self.assertFails(r"uses only behavior-level keys")

    def test_recipe_pointing_at_a_missing_skill_fails(self):
        shutil.rmtree(self.root / "skills" / "security-remediation")
        self.assertFails(r"security-triage\.yaml: .*does not point at an existing skill")

    def test_recipe_without_the_approval_checkpoint_fails(self):
        self.edit("recipes/security-remediation.yaml", "      required: true\n", "      required: false\n")
        self.assertFails(r"stage 'remediation' can change the target but no earlier stage requires approval")

    def test_gate_that_approves_itself_on_timeout_fails(self):
        # The recipes engine accepts this and, after the timeout, continues with
        # nobody having approved anything.
        self.edit("recipes/security-remediation.yaml", "      default: deny\n", "      default: approve\n")
        self.assertFails(r"stage 'prioritization': approval default 'approve'")
        self.assertFails(r"stage 'remediation' can change the target but no earlier stage requires approval")

    def test_gate_moved_before_the_diagnosis_fails(self):
        # when: before_stage pauses before the stage runs, so the person would
        # approve changes without having seen the diagnosis or the proposal.
        self.edit("recipes/security-remediation.yaml", "      required: true\n",
                  "      required: true\n      when: before_stage\n")
        self.assertFails(r"stage 'prioritization': approval uses undefined \{\{diagnosis_and_proposal\}\}")

    def test_gate_with_unknown_position_fails(self):
        self.edit("recipes/security-remediation.yaml", "      required: true\n",
                  "      required: true\n      when: later\n")
        self.assertFails(r"stage 'prioritization': approval when 'later'")

    def test_recipe_change_stage_or_step_synonym_before_approval_fails(self):
        self.edit("recipes/security-triage.yaml", "  - name: evidence-and-validation\n", "  - name: update-deps\n")
        self.assertFails(r"stage 'update-deps' can change the target but no earlier stage requires approval")
        self.edit("recipes/security-triage.yaml", "  - name: update-deps\n", "  - name: evidence-and-validation\n")
        self.edit("recipes/security-triage.yaml", "      - id: gather-and-classify\n", "      - id: edit-config\n")
        self.assertFails(r"step 'edit-config'.*can change the target but no earlier stage requires approval")

    def test_recipe_using_an_undefined_variable_fails(self):
        self.edit("recipes/security-triage.yaml", "{{classified_candidates}}", "{{not_defined_anywhere}}")
        self.assertFails(r"uses \{\{not_defined_anywhere\}\} before it is defined")

    def test_malformed_recipe_yaml_fails(self):
        (self.root / "recipes" / "security-triage.yaml").write_text("name: security-triage\nstages: &anchor\n  - x\n", encoding="utf-8")
        self.assertFails(r"security-triage\.yaml parses")

    def test_cli_entry_point_reports_what_was_not_exercised(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = smoke.main(["--root", str(self.root), "--no-cli"])
        output = buffer.getvalue()
        self.assertEqual(code, 0, output)
        self.assertIn("Not exercised:", output)
        self.assertIn("Loading the bundle or behavior in a real Amplifier host", output)
        self.assertIn("follow a moving branch", output)
        self.edit("bundle.md", "@anchors:context/system.md", "@nowhere:context/system.md")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(smoke.main(["--root", str(self.root), "--no-cli"]), 1)


class YamlReaderTests(unittest.TestCase):
    def test_reads_the_subset_the_files_use(self):
        data = smoke.parse_yaml(
            "# comment\nname: demo  # trailing\ncount: 7\nflag: true\nempty: \"\"\nquoted: \"@ns:skills\"\n"
            "flow: [a, \"b, c\", 3]\nfolded: >-\n  one\n  two\n\n  three\nliteral: |\n  keep # this\n    indent\n"
            "items:\n  - id: first\n    nested:\n      - x\n  - plain\n")
        self.assertEqual(data["name"], "demo")
        self.assertEqual((data["count"], data["flag"], data["empty"], data["quoted"]), (7, True, "", "@ns:skills"))
        self.assertEqual(data["flow"], ["a", "b, c", 3])
        self.assertEqual(data["folded"], "one two\nthree")
        self.assertEqual(data["literal"], "keep # this\n  indent\n")
        self.assertEqual(data["items"], [{"id": "first", "nested": ["x"]}, "plain"])

    def test_refuses_what_it_does_not_understand(self):
        for text in ("a: &anchor 1\n", "a: *alias\n", "a: !!python/object:os.system x\n", "a: {b: 1}\n",
                     "a: 1\na: 2\n", "\ta: 1\n", "a: @ns:skills\n", "---\na: 1\n", "a: 1\n  b: 2\n", "a: [1, [2]]\n",
                     "a: \"open\n", "just a line\n"):
            with self.assertRaises(smoke.YamlError, msg=text):
                smoke.parse_yaml(text)

    def test_frontmatter_split(self):
        front, body = smoke.split_frontmatter("---\na: 1\n---\n\nBody\n")
        self.assertEqual((smoke.parse_yaml(front), body.strip()), ({"a": 1}, "Body"))
        with self.assertRaises(smoke.YamlError):
            smoke.split_frontmatter("a: 1\n")


class HygieneTests(unittest.TestCase):
    def test_owned_files_hold_no_local_paths_or_addresses(self):
        files = []
        for entry in OWNED:
            path = ROOT / entry
            files += [p for p in path.rglob("*") if p.is_file()] if path.is_dir() else [path]
        self.assertGreater(len(files), 40)
        for path in files:
            if "__pycache__" in path.parts or path.name == ".DS_Store":
                continue  # caches and Finder metadata: ignored by git, never published
            self.assertTrue(path.is_file(), f"missing: {path.relative_to(ROOT)}")
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"/(Users|home)/[A-Za-z0-9._-]+/", str(path.relative_to(ROOT)))
            self.assertNotRegex(text, r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.(com|org|net|io|dev)\b", str(path.relative_to(ROOT)))

    def test_smoke_script_never_touches_user_configuration(self):
        text = (ROOT / "scripts" / "smoke_amplifier.py").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"Path\.home\(\)|expanduser|bundle\", \"add|\"use\"|\"update\"")
        self.assertEqual(len(re.findall(r"subprocess\.run\(", text)), 1)
        self.assertIn('[command, "--version"]', text)


if __name__ == "__main__":
    unittest.main()
