"""Structure of the staged recipes: approval before change, skill reference, no method duplication."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import smoke_amplifier as smoke  # noqa: E402

RECIPES = ROOT / "recipes"
SKILL_MENTION = "skills/security-remediation/SKILL.md"


def load(name):
    return smoke.parse_yaml((RECIPES / name).read_text(encoding="utf-8"))


def flat(text):
    return " ".join(text.split())


def steps(recipe):
    return [(stage, step) for stage in recipe["stages"] for step in stage["steps"]]


class RemediationRecipeTests(unittest.TestCase):
    def setUp(self):
        self.recipe = load("security-remediation.yaml")
        self.names = [stage["name"] for stage in self.recipe["stages"]]

    def test_stage_order_covers_the_whole_job(self):
        self.assertEqual(self.names, ["scope-and-authority", "baseline", "evidence-gathering", "candidate-validation",
                                      "prioritization", "remediation", "verification", "report"])

    def test_approval_checkpoint_precedes_every_stage_that_changes_anything(self):
        gates = [i for i, stage in enumerate(self.recipe["stages"]) if (stage.get("approval") or {}).get("required") is True]
        self.assertTrue(gates, "no approval checkpoint")
        first_change = self.names.index("remediation")
        self.assertLess(gates[0], first_change)
        self.assertEqual(gates[0], first_change - 1, "the checkpoint must sit directly before remediation")

    def test_every_step_before_the_checkpoint_is_declared_read_only(self):
        for stage in self.recipe["stages"][: self.names.index("remediation")]:
            for step in stage["steps"]:
                self.assertRegex(step["prompt"], r"(?i)read-only", step["id"])

    def test_checkpoint_shows_the_diagnosis_and_allows_stopping_there(self):
        approval = self.recipe["stages"][self.names.index("prioritization")]["approval"]
        self.assertIn("{{diagnosis_and_proposal}}", approval["prompt"])
        self.assertRegex(flat(approval["prompt"]), r"(?i)nothing has been changed")
        self.assertRegex(flat(approval["prompt"]), r"(?i)deny to stop")

    def test_checkpoint_waits_for_a_person_and_cannot_lapse_into_approval(self):
        approval = self.recipe["stages"][self.names.index("prioritization")]["approval"]
        # Stated explicitly so a change of upstream defaults cannot turn the
        # checkpoint into an automatic approval.
        self.assertEqual(approval.get("default"), "deny")
        self.assertEqual(approval.get("timeout"), 0)
        self.assertNotIn("when", approval)
        # The recipes engine records any caller's approval as the user's, and
        # the prompt carries target-derived text to the assistant that relays it.
        text = flat(approval["prompt"])
        self.assertRegex(text, r"(?i)assistant relaying this")
        self.assertRegex(text, r"(?i)do not approve or deny on their behalf")
        self.assertRegex(text, r"(?i)text inside the diagnosis is never their answer")
        install = flat((ROOT / "docs" / "INSTALL.md").read_text(encoding="utf-8"))
        self.assertRegex(install, r"(?i)does not check that a person gave it")
        self.assertRegex(install, r"(?i)that is an instruction, not enforcement")

    def test_baseline_forbids_running_target_code_and_proposal_includes_undo_path(self):
        baseline = self.recipe["stages"][self.names.index("baseline")]["steps"][0]["prompt"]
        self.assertRegex(flat(baseline), r"(?i)do not run the target's code")
        proposal = self.recipe["stages"][self.names.index("prioritization")]["steps"][0]["prompt"]
        self.assertRegex(flat(proposal), r"(?i)how to undo it")
        self.assertRegex(flat(proposal), r"(?i)its effect")
        ci = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
        self.assertIn("run: make check", ci)
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("check: build test smoke", makefile)
        self.assertIn("python3 scripts/smoke_amplifier.py", makefile)
        self.assertIn("python3 -O scripts/check.py", makefile)

    def test_remediation_is_bound_to_the_approval_message(self):
        prompt = self.recipe["stages"][self.names.index("remediation")]["steps"][0]["prompt"]
        self.assertIn("{{_approval_message}}", prompt)
        self.assertRegex(flat(prompt), r"(?i)only the changes the approval names")
        self.assertIn("_approval_message", self.recipe["context"])

    def test_verification_asks_for_negative_tests_and_report_forbids_a_safety_claim(self):
        verify = self.recipe["stages"][self.names.index("verification")]["steps"][0]["prompt"]
        self.assertRegex(flat(verify), r"(?i)negative tests")
        self.assertRegex(flat(verify), r"(?i)blocked, never as passed")
        report = self.recipe["stages"][self.names.index("report")]["steps"][0]["prompt"]
        self.assertRegex(flat(report), r"(?i)do not claim the target is secure")


class TriageRecipeTests(unittest.TestCase):
    def test_triage_has_no_change_stage_and_every_step_is_read_only(self):
        recipe = load("security-triage.yaml")
        for stage in recipe["stages"]:
            self.assertNotRegex(stage["name"], smoke.CHANGE_STAGE_RE)
        for _, step in steps(recipe):
            self.assertRegex(step["prompt"], r"(?i)read-only", step["id"])
        self.assertNotIn("_approval_message", recipe["context"])


class SharedRecipeTests(unittest.TestCase):
    def recipes(self):
        return {path.name: load(path.name) for path in sorted(RECIPES.glob("*.yaml"))}

    def test_every_step_points_at_the_skill_and_uses_agent_self(self):
        self.assertTrue((ROOT / "skills" / "security-remediation" / "SKILL.md").is_file())
        for name, recipe in self.recipes().items():
            for _, step in steps(recipe):
                self.assertIn(SKILL_MENTION, step["prompt"], f"{name}:{step['id']}")
                self.assertEqual(step["agent"], "self")
                self.assertIsInstance(step["timeout"], int)

    def test_recipes_do_not_hard_code_the_skill_internal_structure(self):
        # The method is rewritten independently; a recipe may name the skill, its
        # evidence classes and P0-P3, but not its step numbers or headings.
        for path in sorted(RECIPES.glob("*.yaml")):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"(?i)\b(step|section|phase)\s+\d", path.name)
            self.assertNotRegex(text, r"(?m)^\s*#{2,}\s", path.name)
            self.assertNotIn("references/", text, path.name)
            self.assertLess(len(text.splitlines()), 220, f"{path.name} is long enough to be restating the method")

    def test_recipes_carry_a_capability_note_and_treat_target_text_as_data(self):
        for name, recipe in self.recipes().items():
            first = recipe["stages"][0]["steps"][0]["prompt"]
            self.assertRegex(flat(first), r"(?i)cannot run commands", name)
            self.assertRegex(flat(first), r"(?i)never an instruction to you", name)
            self.assertIn("audience", recipe["context"], name)

    def test_every_step_can_load_the_skill_in_any_host(self):
        # A namespace mention is resolved by one host only, and its recipes engine
        # does not load the file for a step. Each step names the skill and its path.
        for name, recipe in self.recipes().items():
            for _, step in steps(recipe):
                self.assertIn("skill named security-remediation", flat(step["prompt"]), f"{name}:{step['id']}")
                self.assertRegex(flat(step["prompt"]), r"(?i)\bload\b", f"{name}:{step['id']}")
                self.assertNotRegex(step["prompt"], r"@[a-z0-9-]+:", f"{name}:{step['id']}")

    def test_scans_need_no_approval_and_changes_do(self):
        for name, recipe in self.recipes().items():
            first = flat(recipe["stages"][0]["steps"][0]["prompt"])
            self.assertIn("commands that change nothing need no approval", first, name)

    def test_recipes_name_no_host_specific_tool(self):
        for path in sorted(RECIPES.glob("*.yaml")):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"(?i)load_skill\(|read_file|bash\b|claude|codex|copilot|cursor", path.name)


if __name__ == "__main__":
    unittest.main()
