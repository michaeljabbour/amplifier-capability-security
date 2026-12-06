"""Textual safety contracts, not evidence that a model follows the method."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills/security-remediation"


class MethodContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.skill = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        cls.workflow = (SKILL / "references/workflow.md").read_text(encoding="utf-8")

    def section(self, start, end):
        return self.workflow.split(start, 1)[1].split(end, 1)[0]

    def test_authority_is_decided_before_first_tool_call(self):
        gate = self.skill.split("## Capability levels", 1)[1].split("| Level", 1)[0]
        self.assertIn("before the first tool call", gate)
        self.assertIn("A request to diagnose is itself the authority to look", gate)
        self.assertIn("any scan or diagnostic command that changes nothing", gate)
        self.assertIn("Only a change needs the person's approval", gate)
        self.assertIn("Running the target's own code is not a scan", gate)

    def test_auto_mode_requires_host_enforcement_and_bounded_approval(self):
        gate = self.skill.split("## Capability levels", 1)[1].split("| Level", 1)[0]
        for contract in (
            "verify approval independently of the agent",
            "reject agent self-approval",
            "use read-only triage",
            "authorize a large fix or batch in advance",
            "rollback point and stop conditions",
            "The mode name alone grants nothing",
            "unless separately and explicitly approved",
        ):
            with self.subTest(contract=contract):
                self.assertIn(contract, gate)

    def test_uncertain_exposure_is_not_automatically_nonurgent(self):
        evidence = self.section("### Needs validation", "### Not a vulnerability")
        self.assertNotIn("stays off the urgent list", evidence)
        self.assertIn("provisional", evidence)
        priority = self.section("### Choosing the level", "### Advisory data")
        self.assertNotIn("or confined to development and test tooling", priority)
        self.assertIn("release credentials", priority)

    def test_migration_covers_stored_data_and_bounds_fallback(self):
        migration = self.section("### Post-quantum migration", "### Legacy protocols")
        for concept in ("key wrapping", "backups", "already copied", "review date",
                        "downgrade", "restore", "unknown", "key-encapsulation", "signature"):
            self.assertIn(concept, migration)
        inventory = self.section("### Cryptographic inventory", "### Legacy protocols")
        self.assertIn("every termination", inventory)
        self.assertIn("wrapping", inventory)

    def test_tool_server_security_is_not_gated_on_prompt_injection(self):
        agents = self.section("### AI-agent integrations", "## Verification ladder")
        for concept in ("prompt-injection exposure", "independently", "audience", "issuer",
                        "token passthrough", "redirect", "resolved address", "metadata",
                        "same allowed host", "before any side effect"):
            self.assertIn(concept, agents)
        self.assertNotIn("One or two conditions is a hardening item, not an urgent one", agents)


if __name__ == "__main__":
    unittest.main()
