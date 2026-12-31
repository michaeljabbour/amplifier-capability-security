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

    def test_computer_check_covers_assistants_and_hides_secret_values(self):
        playbook = self.section("### A personal computer or phone", "### Forwarded cryptographic alarms")
        self.assertIn("Look at the AI assistants on the device", playbook)
        self.assertIn("The assistant doing this check is one of them", playbook)
        self.assertIn("for the person and that organization", playbook)
        self.assertIn("Stay out of personal content", playbook)
        secrets = self.skill.split("Secrets and untrusted content", 1)[1].split("\nChanges", 1)[0]
        self.assertIn("is not displayed whole", secrets)
        self.assertIn("prints names and hides values", secrets)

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

    def test_named_algorithm_notice_has_a_class_tiers_and_guardrails(self):
        alarms = self.section("### Forwarded cryptographic alarms", "### Post-quantum migration")
        for concept in ("Authoritative named-algorithm notice", "same algorithm and parameters",
                        "silence about an algorithm", "continued: the follow-up that named algorithms"):
            self.assertIn(concept, alarms)
        migration = self.section("### Post-quantum migration", "### Cryptographic inventory")
        for concept in ("Algorithms named in an authoritative notice", "mitigate immediately", "transition quickly",
                        "never P3", "internet-facing", "compensating control", "classical component",
                        "not named is not cleared", "national security systems", "is refused afterwards"):
            self.assertIn(concept, migration)
        self.assertNotIn("Short-lived server certificates and ordinary host keys stay P3 until the ecosystem offers a standard path.",
                         migration)
        inventory = self.section("### Cryptographic inventory", "### Legacy protocols")
        for concept in ("curve name", "group number", "pairing", "components of a hybrid"):
            self.assertIn(concept, inventory)
        for concept in ("is not a selection criterion", "class with exceptions", "Internal-only use",
                        "availability decision for its owner", "For planning, treat a hybrid"):
            self.assertIn(concept, migration)
        self.assertNotIn("binds those systems", migration)
        self.assertNotIn("rests on its post-quantum half alone", migration)
        steps = alarms.split("**Step 3.", 1)[1].split("Do not:", 1)[0]
        self.assertLess(steps.index("If the notice names algorithms"), steps.index("standardized hybrid key exchange"))
        personal = self.section("### A personal computer or phone", "### Forwarded cryptographic alarms")
        self.assertIn("not a reason to go back from a passkey to a password", personal)
        self.assertIn("| Named algorithm |", self.workflow)
        self.assertIn("| Compensating control |", self.workflow)
        dated = self.workflow.split("## Dated reference points", 1)[1]
        self.assertIn("**2026-12-30.**", dated)
        self.assertIn("named in an authoritative notice", self.skill)

    def test_inventory_rules_learned_from_running_on_a_real_machine(self):
        evidence = self.section("## Evidence model", "## Safe diagnosis procedure")
        for concept in ("stays confirmed", "describes a check, not a fix", "Present is not negotiated",
                        "A dated entry in this reference is a lead"):
            self.assertIn(concept, evidence)
        inventory = self.section("### Cryptographic inventory", "### Legacy protocols")
        for concept in ("Whose it is", "its maker's to change", "A name is not a use", "Chosen or dictated",
                        "whether it offers the target", "A helper's list"):
            self.assertIn(concept, inventory)
        migration = self.section("### Post-quantum migration", "### Cryptographic inventory")
        self.assertIn("Keeping what is already in place", migration)
        personal = self.section("### A personal computer or phone", "### Forwarded cryptographic alarms")
        for concept in ("registered on the person's online accounts", "without signing in"):
            self.assertIn(concept, personal)

    def test_tool_server_security_is_not_gated_on_prompt_injection(self):
        agents = self.section("### AI-agent integrations", "## Verification ladder")
        for concept in ("prompt-injection exposure", "independently", "audience", "issuer",
                        "token passthrough", "redirect", "resolved address", "metadata",
                        "same allowed host", "before any side effect"):
            self.assertIn(concept, agents)
        self.assertNotIn("One or two conditions is a hardening item, not an urgent one", agents)

    def test_edge_cdn_and_origin_protection_covers_bypass_tls_and_lockout_safety(self):
        edge = self.section("### Edge, CDN, and origin protection", "### A personal computer or phone")
        for concept in ("origin bypass", "unverified full mode", "strict mode", "mutual TLS",
                        "multi-tenant CDN", "stale lists", "administrative access", "rollback",
                        "public development or preview URLs", "mitigation, never as a root-cause fix",
                        "ingestion delay"):
            self.assertIn(concept, edge)
        self.assertIn("Edge, CDN, and origin protection", self.skill)

    def test_encryption_at_rest_covers_whole_system_and_upgradability(self):
        step3 = self.skill.split("### 3. Build evidence", 1)[1].split("### 4. Validate", 1)[0]
        self.assertIn("encryption at rest across the whole system, not only inside a repository", step3)
        self.assertIn("whether each layer can be upgraded", step3)
        at_rest = self.section("### Encryption at rest across the system", "### AI-agent integrations")
        for concept in ("Disks, volumes and filesystems", "Databases and local stores",
                        "Object storage, archives and backups", "Secret stores, keychains and platform state",
                        "Application and repository storage", "Self-describing, versioned format",
                        "Configurable rather than fixed", "Safe migration path", "Recovery continuity",
                        "not checked", "downgrade to a retired cipher"):
            self.assertIn(concept, at_rest)
        inventory = self.section("### Cryptographic inventory", "### Legacy protocols")
        self.assertIn("System storage layers, not only the repository", inventory)
        self.assertIn("upgradable", inventory)


if __name__ == "__main__":
    unittest.main()
