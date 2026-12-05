"""scripts/check.py against a synthetic repository in a temporary folder.

Each case runs the real script in a subprocess, normally and under ``python -O``,
so a rule that only holds while ``assert`` is enabled cannot pass.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
try:
    import check  # only for the names the script itself requires; never duplicated here
finally:
    sys.path.remove(str(SCRIPTS))

SKILL = "skills/security-remediation"


def skill_text(sections=check.REQUIRED_SECTIONS) -> str:
    body = "".join(f"## {section}\n\nText.\n\n" for section in sections)
    return ("---\nname: security-remediation\ndescription: Demo method. USE WHEN testing the checker.\n---\n\n"
            "# Security Remediation\n\n" + body + "Details: `read references/workflow.md` and [the workflow](references/workflow.md).\n")


class CheckCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="check-fixture-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "repo"
        (self.root / "scripts").mkdir(parents=True)
        for name in ("capability.py", "check.py"):
            shutil.copyfile(SCRIPTS / name, self.root / "scripts" / name)
        self.write("capability.json", json.dumps({
            "id": "security-remediation", "display_name": "Security Remediation", "kind": "skill", "promise": "Demo.",
            "skill_path": SKILL, "docs": ["README.md", "CHANGELOG.md"]}))
        self.write("project.json", json.dumps({
            "name": check.PROJECT_NAME, "displayName": "Security Remediation", "version": "1.2.3", "kind": "skill",
            "skill": SKILL + "/SKILL.md", "amplifierBundle": "bundle.md"}))
        self.write("bundle.md", "---\nbundle:\n  name: security\n  version: 1.2.3\n---\n\nBody.\n")
        self.write("behaviors/security.yaml", "bundle:\n  name: security-remediation-behavior\n  version: 1.2.3\n")
        self.write("CHANGELOG.md", "# Changelog\n\n## 1.2.3 — 2026-01-01\n\n- Now.\n\n## 1.2.2\n\n- Before.\n")
        self.write("README.md", "# Demo\n")
        self.write(SKILL + "/SKILL.md", skill_text())
        self.write(SKILL + "/LICENSE", "MIT\n")
        self.write(SKILL + "/references/workflow.md", "# Workflow detail\n\nBack to [the skill](../SKILL.md).\n")

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def edit(self, relative, old, new):
        text = (self.root / relative).read_text(encoding="utf-8")
        self.assertIn(old, text)
        self.write(relative, text.replace(old, new))

    def edit_json(self, relative, **changes):
        data = json.loads((self.root / relative).read_text(encoding="utf-8"))
        data.update(changes)
        self.write(relative, json.dumps(data))

    def run_check(self, *flags):
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        env.pop("PYTHONOPTIMIZE", None)
        return subprocess.run([sys.executable, *flags, str(self.root / "scripts" / "check.py")], cwd=self.root.parent,
                              env=env, capture_output=True, text=True, timeout=60)

    def assert_valid(self):
        for flags in ((), ("-O",)):
            done = self.run_check(*flags)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(json.loads(done.stdout)["metadata"], "valid")

    def assert_rejected(self, pattern):
        for flags in ((), ("-O",), ("-OO",)):
            done = self.run_check(*flags)
            self.assertNotEqual(done.returncode, 0, f"{flags}: accepted\n{done.stdout}")
            self.assertRegex(done.stderr, pattern)
            self.assertNotIn("Traceback", done.stderr)
            self.assertNotIn('"metadata": "valid"', done.stdout)


class ValidTests(CheckCase):
    def test_consistent_repository_passes_with_and_without_optimisation(self):
        self.assert_valid()

    def test_environment_optimise_flag_does_not_disable_checks(self):
        self.edit_json("project.json", name="wrong")
        env = {**os.environ, "PYTHONOPTIMIZE": "1", "PYTHONDONTWRITEBYTECODE": "1"}
        done = subprocess.run([sys.executable, str(self.root / "scripts" / "check.py")], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 1)
        self.assertIn("project.json name", done.stderr)

    def test_examples_in_code_and_comments_are_not_treated_as_citations(self):
        self.edit(SKILL + "/SKILL.md", "Details:", "```markdown\n[example](references/not-real.md)\n```\n\n"
                  "<!-- `references/retired.md` -->\n\nDetails:")
        self.assert_valid()

    def test_unreleased_changelog_heading_is_not_a_release(self):
        self.edit("CHANGELOG.md", "## 1.2.3", "## Unreleased\n\n- Soon.\n\n## 1.2.3")
        self.assert_valid()

    def test_folded_frontmatter_description_is_read(self):
        self.edit(SKILL + "/SKILL.md", "description: Demo method. USE WHEN testing the checker.",
                  "description: >-\n  Demo method.\n  USE WHEN testing the checker.")
        self.assert_valid()

    def test_description_a_strict_yaml_reader_would_reject_is_refused(self):
        self.edit(SKILL + "/SKILL.md", "description: Demo method. USE WHEN testing the checker.",
                  "description: Demo method: with a colon. USE WHEN testing the checker.")
        self.assert_rejected("frontmatter description contains ': ' or ' #'")

    def test_all_problems_are_reported_together(self):
        self.edit_json("project.json", name="wrong", amplifierBundle="missing.md")
        done = self.run_check()
        self.assertEqual(done.returncode, 1)
        self.assertIn("project.json name", done.stderr)
        self.assertIn("project.json amplifierBundle does not exist: missing.md", done.stderr)
        self.assertIn("2 problem(s)", done.stderr)


class DriftTests(CheckCase):
    def test_project_name(self):
        self.edit_json("project.json", name="wrong")
        self.assert_rejected("project.json name must be")

    def test_capability_id_differs_from_skill_directory(self):
        self.edit_json("capability.json", id="totally-different")
        self.assert_rejected("id 'totally-different' differs from the skill directory name 'security-remediation'")

    def test_frontmatter_name_differs_from_id(self):
        self.edit(SKILL + "/SKILL.md", "name: security-remediation", "name: something-else")
        self.assert_rejected("frontmatter name 'something-else' differs from capability.json id")

    def test_frontmatter_must_be_closed_and_first(self):
        self.edit(SKILL + "/SKILL.md", "---\nname:", "\n---\nname:")
        self.assert_rejected("must start with a closed '---' frontmatter block")

    def test_frontmatter_must_be_closed(self):
        self.edit(SKILL + "/SKILL.md", "testing the checker.\n---\n", "testing the checker.\n")
        self.assert_rejected("must start with a closed '---' frontmatter block")

    def test_description_outside_frontmatter_does_not_count(self):
        self.edit(SKILL + "/SKILL.md", "description: Demo method. USE WHEN testing the checker.\n---\n",
                  "---\n\n<!-- description: Demo method. USE WHEN testing the checker. -->\n")
        self.assert_rejected("frontmatter needs a description")

    def test_description_needs_trigger_phrase(self):
        self.edit(SKILL + "/SKILL.md", "USE WHEN testing", "Useful for testing")
        self.assert_rejected("description must say 'USE WHEN'")

    def test_each_required_section_must_be_a_real_heading(self):
        for section in check.REQUIRED_SECTIONS:
            others = [name for name in check.REQUIRED_SECTIONS if name != section and section not in name]
            hidden = {
                "html comment": f"<!-- ## {section} -->\n\n",
                "code fence": f"```markdown\n## {section}\n```\n\n",
                "tilde fence": f"~~~\n## {section}\n~~~\n\n",
                "plain text": f"The {section} section is described elsewhere.\n\n",
                "indented code": f"    ## {section}\n\n",
            }
            for kind, block in hidden.items():
                with self.subTest(section=section, kind=kind):
                    self.write(SKILL + "/SKILL.md", skill_text(others).replace("Details:", block + "Details:"))
                    self.assert_rejected("no Markdown heading for the required section: " + section)

    def test_sections_only_in_a_comment(self):
        words = " ".join(check.REQUIRED_SECTIONS)
        self.write(SKILL + "/SKILL.md", "---\nname: security-remediation\n---\n<!-- description: USE WHEN " + words + " -->\n")
        self.assert_rejected("no Markdown heading for the required section")

    def test_versions_must_agree(self):
        cases = {
            "project.json": ('"version": "1.2.3"', '"version": "9.9.9"', "differs from project.json version '9.9.9'"),
            "bundle.md": ("version: 1.2.3", "version: 1.2.4", "bundle.md version '1.2.4' differs"),
            "behaviors/security.yaml": ("version: 1.2.3", "version: 1.3.0", "behaviors/security.yaml version '1.3.0' differs"),
            "CHANGELOG.md": ("## 1.2.3", "## 1.2.4", "Newest CHANGELOG.md release heading '1.2.4' differs"),
        }
        for relative, (old, new, pattern) in cases.items():
            with self.subTest(file=relative):
                self.edit(relative, old, new)
                self.assert_rejected(pattern)
                self.edit(relative, new, old)

    def test_bundle_version_must_be_in_its_frontmatter(self):
        self.write("bundle.md", "---\nbundle:\n  name: security\n---\n\nversion: 1.2.3\n")
        self.assert_rejected("bundle.md version 'None' differs")

    def test_changelog_must_exist_and_lead_with_the_current_version(self):
        self.edit("CHANGELOG.md", "## 1.2.3 — 2026-01-01\n\n- Now.\n\n", "")
        self.assert_rejected("Newest CHANGELOG.md release heading '1.2.2' differs")
        (self.root / "CHANGELOG.md").unlink()
        self.assert_rejected("Cannot read CHANGELOG.md")

    def test_listed_paths_must_exist(self):
        cases = (
            ("capability.json", {"docs": ["README.md", "NOPE.md"]}, r"capability.json docs\[1\] does not exist: NOPE.md"),
            ("capability.json", {"docs": ["../outside.md"]}, r"docs\[0\] points outside the repository"),
            ("capability.json", {"docs": "README.md"}, "docs must be a list"),
            ("capability.json", {"skill_path": "skills/absent"}, "skill_path does not exist: skills/absent"),
            ("project.json", {"amplifierBundle": "missing.md"}, "project.json amplifierBundle does not exist: missing.md"),
            ("project.json", {"skill": "skills/other/SKILL.md"}, "project.json skill 'skills/other/SKILL.md' differs"),
            ("project.json", {"displayName": "Other"}, "project.json displayName 'Other' differs"),
            ("project.json", {"kind": "tool"}, "project.json kind 'tool' differs"),
        )
        for relative, changes, pattern in cases:
            with self.subTest(changes=changes):
                saved = (self.root / relative).read_text(encoding="utf-8")
                self.edit_json(relative, **changes)
                self.assert_rejected(pattern)
                self.write(relative, saved)

    def test_cited_reference_in_backticks_must_exist(self):
        (self.root / SKILL / "references" / "workflow.md").rename(self.root / SKILL / "references" / "gone.md")
        self.edit(SKILL + "/SKILL.md", " and [the workflow](references/workflow.md)", "")
        self.assert_rejected("cites a reference that does not exist in the skill: references/workflow.md")

    def test_cited_reference_as_link_must_exist(self):
        self.edit(SKILL + "/SKILL.md", "[the workflow](references/workflow.md)", "[the playbook](references/playbook.md#top)")
        self.assert_rejected("cites a reference that does not exist in the skill: references/playbook.md")

    def test_relative_links_must_resolve_inside_the_skill(self):
        cases = (
            (SKILL + "/SKILL.md", "[readme](../../README.md)", "escapes its package"),
            (SKILL + "/references/workflow.md", "[readme](../../../README.md)", "escapes its package"),
            (SKILL + "/references/workflow.md", "[other](other.md)", r"Missing installed reference: references/other.md \(linked from references/workflow.md\)"),
            (SKILL + "/SKILL.md", '[titled](docs/guide.md "Guide")', r"Missing installed reference: docs/guide.md \(linked from SKILL.md\)"),
        )
        for relative, link, pattern in cases:
            with self.subTest(link=link):
                saved = (self.root / relative).read_text(encoding="utf-8")
                self.write(relative, saved + "\n" + link + "\n")
                self.assert_rejected(pattern)
                self.write(relative, saved)

    def test_placeholder_text_is_reported_with_its_file(self):
        self.write("README.md", "# Demo\n\nREPLACE_ME\n")
        self.assert_rejected("Placeholder REPLACE_ME left in README.md")

    def test_broken_inputs_give_messages_not_tracebacks(self):
        (self.root / "README.md").write_bytes(b"\xff\xfe")
        self.assert_rejected("Cannot read README.md")
        self.write("README.md", "# Demo\n")
        saved = (self.root / "project.json").read_text(encoding="utf-8")
        self.write("project.json", "{not json")
        self.assert_rejected("project.json is not valid JSON")
        (self.root / "project.json").unlink()
        self.assert_rejected("Cannot read project.json")
        self.write("project.json", saved)
        self.write("capability.json", "{not json")
        self.assert_rejected("capability.json: ")

    def test_secret_like_file_in_skill_is_reported_by_name(self):
        (self.root / SKILL / "id_ed25519").touch()
        self.assert_rejected("Portable skill: Environment or credential file in portable package: id_ed25519")

    def test_project_behavior_site_and_recipes_paths_and_versions_are_checked(self):
        self.write("recipes/demo.yaml", "name: demo\nversion: \"1.2.3\"\n")
        self.write("site/README.md", "# Site\n")
        self.edit_json("project.json", amplifierBehavior="behaviors/security.yaml", site="site/README.md", recipes=["recipes/demo.yaml"])
        self.assert_valid()

        self.edit("recipes/demo.yaml", 'version: "1.2.3"', 'version: "9.9.9"')
        self.assert_rejected("recipes/demo.yaml version '9.9.9' differs from project.json version '1.2.3'")
        self.edit("recipes/demo.yaml", 'version: "9.9.9"', 'version: "1.2.3"')

        self.edit_json("project.json", amplifierBehavior="behaviors/missing.yaml")
        self.assert_rejected("project.json amplifierBehavior does not exist: behaviors/missing.yaml")


class MethodSafetyTests(unittest.TestCase):
    """Guard against safety contradictions in the canonical method."""

    def test_description_fits_the_strictest_known_host_limit(self):
        skill = (ROOT / SKILL / "SKILL.md").read_text(encoding="utf-8")
        description = next(line for line in skill.splitlines() if line.startswith("description: "))[len("description: "):]
        self.assertLessEqual(len(description), 400)
        self.assertIn("USE WHEN", description)

    def test_baseline_step_gates_running_tests_on_scope_and_safety(self):
        skill = (ROOT / SKILL / "SKILL.md").read_text(encoding="utf-8")
        step2 = skill.split("### 2. Preserve the starting state", 1)[1].split("### 3.", 1)[0]
        self.assertRegex(step2, r"(?i)only when.*safe|within scope.*safe|Commands that run the target's code")

    def test_exposed_secret_playbook_prevents_lockout_and_handles_accidental_read(self):
        workflow = (ROOT / SKILL / "references" / "workflow.md").read_text(encoding="utf-8")
        section = workflow.split("### Exposed secret", 1)[1].split("### Forwarded", 1)[0]
        self.assertRegex(section, r"(?i)replacement.*before revoking|issu\w+ a replacement.*verif\w+.*revok")
        self.assertRegex(section, r"(?i)stop reading|session log|model provider")

    def test_planted_instruction_reporting_warns_against_second_order_injection(self):
        workflow = (ROOT / SKILL / "references" / "workflow.md").read_text(encoding="utf-8")
        section = workflow.split("### Content is data", 1)[1].split("### Commands that run", 1)[0]
        self.assertRegex(section, r"(?i)summarize|downstream|longer fence|defang")


if __name__ == "__main__":
    unittest.main()
