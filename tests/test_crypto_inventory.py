"""The inventory helper reads public material only and reports candidates, not verdicts."""
import base64
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "crypto_inventory.py"
spec = importlib.util.spec_from_file_location("crypto_inventory", SCRIPT)
assert spec is not None and spec.loader is not None
inventory = importlib.util.module_from_spec(spec)
sys.modules["crypto_inventory"] = inventory
spec.loader.exec_module(inventory)


def blob(*parts: bytes) -> str:
    return base64.b64encode(b"".join(struct.pack(">I", len(p)) + p for p in parts)).decode()


def line(kind: str, *parts: bytes) -> str:
    return kind + " " + blob(kind.encode(), *parts) + " fixture"


def rsa_line(bits: int) -> str:
    return line("ssh-rsa", bytes([1, 0, 1]), bytes([0]) + bytes([255]) * (bits // 8))


ONE = bytes([1])
ED25519 = line("ssh-ed25519", ONE * 32)
DSA = line("ssh-dss", ONE * 128, ONE * 20, ONE * 128, ONE * 128)
P256 = line("ecdsa-sha2-nistp256", b"nistp256", bytes([4]) + ONE * 64)
P384 = line("ecdsa-sha2-nistp384", b"nistp384", bytes([4]) + ONE * 96)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.ssh = self.home / ".ssh"
        self.ssh.mkdir()
        self.addCleanup(self.tmp.cleanup)

    def write(self, relative: str, text: str) -> Path:
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def items(self, **kwargs):
        return inventory.build_report(home=self.home, run_commands=False, **kwargs)


class ClassificationTests(unittest.TestCase):
    def test_tiers_follow_the_named_list(self):
        cases = {
            "ssh-dss": "immediate", "ssh-ed25519": "transition", "ecdsa-sha2-nistp256": "transition",
            "sk-ecdsa-sha2-nistp256@openssh.com": "transition", "ecdsa-sha2-nistp384": "not named",
            "ecdsa-sha2-nistp521": "not named", "ssh-rsa": "not named", "curve25519-sha256": "transition",
            "ecdh-sha2-nistp256": "transition", "diffie-hellman-group14-sha256": "not named",
            "modp2048s256": "immediate", "ES256": "transition", "EdDSA": "transition", "ES384": "not named",
        }
        for name, tier in cases.items():
            with self.subTest(name=name):
                self.assertEqual(inventory.classify(name)["tier"], tier)

    def test_class_wording_is_distinguished_from_listed_examples(self):
        self.assertEqual(inventory.classify("ssh-ed25519")["basis"], "listed example")
        self.assertEqual(inventory.classify("curve25519-sha256")["basis"], "class wording")

    def test_hybrid_records_both_components_and_is_never_immediate(self):
        result = inventory.classify("mlkem768x25519-sha256")
        self.assertEqual(result["tier"], "hybrid")
        self.assertEqual(result["components"], ["ML-KEM-768", "X25519"])
        self.assertIn("keep it enabled", result["note"])

    def test_unknown_name_is_unknown_not_clean(self):
        self.assertEqual(inventory.classify("some-new-algorithm")["tier"], "unknown")

    def test_data_file_names_its_source_and_date(self):
        data = json.loads((ROOT / "scripts" / "named_algorithms.json").read_text(encoding="utf-8"))
        self.assertRegex(data["as_of"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertTrue(data["source"].startswith("https://"))
        self.assertIn("re-read", data["note"])


class PublicKeyTests(Fixture):
    def test_public_keys_are_typed_and_sized_from_the_public_half(self):
        self.write(".ssh/id_ed25519.pub", ED25519 + "\n")
        self.write(".ssh/id_rsa.pub", rsa_line(3072) + "\n")
        self.write(".ssh/old.pub", DSA + "\n")
        found = {i["location"]: i for i in self.items()["items"] if i["layer"] == "ssh user key"}
        self.assertEqual(found["~/.ssh/id_ed25519.pub"]["tier"], "transition")
        self.assertEqual(found["~/.ssh/id_rsa.pub"]["parameter"], "3072 bits")
        self.assertEqual(found["~/.ssh/id_rsa.pub"]["tier"], "not named")
        self.assertEqual(found["~/.ssh/old.pub"]["tier"], "immediate")

    def test_private_keys_are_never_opened(self):
        private = self.write(".ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nEXAMPLE-NOT-A-SECRET\n")
        self.write(".ssh/id_ed25519.pub", ED25519 + "\n")
        opened = []
        original = inventory.read_public_text

        def spy(path):
            opened.append(Path(path).name)
            return original(path)

        inventory.read_public_text = spy
        try:
            report = self.items()
        finally:
            inventory.read_public_text = original
        self.assertNotIn("id_ed25519", opened)
        with self.assertRaises(inventory.RefusedPath):
            inventory.read_public_text(private)
        self.assertTrue(any("left unopened" in line for line in report["not_checked"]))
        self.assertNotIn("EXAMPLE-NOT-A-SECRET", json.dumps(report))

    def test_secret_like_names_are_refused_by_name(self):
        for name in ("id_rsa", "id_dsa", "server.key", "tls.pem", ".env", ".env.local", "cert.p12", "credentials", ".npmrc"):
            with self.subTest(name=name):
                self.assertTrue(inventory.is_secret_name(name))
        for name in ("id_rsa.pub", "known_hosts", "config", "package.json", "site.crt"):
            with self.subTest(name=name):
                self.assertFalse(inventory.is_secret_name(name))

    def test_git_signing_key_is_found_in_either_configuration_location(self):
        self.write(".ssh/id_ed25519.pub", ED25519 + "\n")
        for location in (".gitconfig", ".config/git/config"):
            with self.subTest(location=location):
                path = self.write(location, "[user]\n\tsigningkey = ~/.ssh/id_ed25519.pub\n[gpg]\n\tformat = ssh\n"
                                            "[commit]\n\tgpgsign = true\n")
                found = [i for i in self.items()["items"] if i["layer"] == "git signing key"]
                self.assertEqual([(i["algorithm"], i["tier"]) for i in found], [("ssh-ed25519", "transition")])
                self.assertIn("stay verifiable", found[0]["purpose"])
                path.unlink()

    def test_a_linked_settings_file_is_followed_but_a_link_to_a_secret_is_refused(self):
        self.write(".ssh/id_ed25519.pub", ED25519 + "\n")
        real = self.write(".dotfiles/.gitconfig", "[user]\n\tsigningkey = ~/.ssh/id_ed25519.pub\n[gpg]\n\tformat = ssh\n")
        (self.home / ".gitconfig").symlink_to(real)
        found = [i for i in self.items()["items"] if i["layer"] == "git signing key"]
        self.assertEqual([i["algorithm"] for i in found], ["ssh-ed25519"])
        private = self.write(".ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nEXAMPLE-NOT-A-SECRET\n")
        disguised = self.ssh / "looks-public.pub"
        disguised.symlink_to(private)
        with self.assertRaises(inventory.RefusedPath):
            inventory.read_public_text(disguised)
        report = self.items()
        self.assertNotIn("EXAMPLE-NOT-A-SECRET", json.dumps(report))

    def test_known_hosts_are_other_parties_keys_not_findings(self):
        self.write(".ssh/known_hosts", f"host-a {ED25519.split(' fixture')[0]}\n|1|aGFzaA==|aGFzaA== {P256.split(' fixture')[0]}\n"
                   f"@cert-authority *.example.invalid {P384.split(' fixture')[0]}\n# comment\n")
        hosts = [i for i in self.items()["items"] if i["layer"] == "ssh known host"]
        self.assertEqual({i["algorithm"]: i["count"] for i in hosts},
                         {"ssh-ed25519": 1, "ecdsa-sha2-nistp256": 1, "ecdsa-sha2-nistp384": 1})
        self.assertTrue(all(i["ownership"] == "other party" for i in hosts))
        self.assertNotIn("host-a", json.dumps(hosts))

    def test_ssh_config_prints_algorithm_directives_only(self):
        self.write(".ssh/config", "Host box\n  HostName box.example.invalid\n  User alice\n  KexAlgorithms curve25519-sha256\n"
                   "  HostKeyAlgorithms +ssh-dss\n  IdentityFile ~/.ssh/id_ed25519\n")
        report = self.items()
        text = json.dumps(report)
        self.assertNotIn("alice", text)
        self.assertNotIn("box.example.invalid", text)
        directives = [i for i in report["items"] if i["layer"] == "ssh client setting"]
        self.assertIn("immediate", {i["tier"] for i in directives})


class ProjectTests(Fixture):
    def test_a_word_is_not_a_use(self):
        self.write("proj/package.json", json.dumps({
            "name": "x", "scripts": {"verify-translation-pairing": "tsx check.ts"},
            "exports": {"./channel-pairing": "./dist/channel-pairing.js"}, "dependencies": {"left-pad": "1.0.0"}}))
        report = self.items(projects=[self.home / "proj"])
        self.assertEqual([i for i in report["items"] if i["layer"] == "project dependency"], [])

    def test_pairing_library_dependency_is_an_immediate_candidate(self):
        self.write("proj/package.json", json.dumps({"dependencies": {"@noble/bls12-381": "1.4.0", "snarkjs": "0.7.0"}}))
        self.write("proj/requirements.txt", "py_ecc==7.0.0\nrequests>=2\n")
        found = [i for i in self.items(projects=[self.home / "proj"])["items"] if i["layer"] == "project dependency"]
        self.assertEqual({i["algorithm"] for i in found}, {"@noble/bls12-381", "snarkjs", "py_ecc"})
        self.assertTrue(all(i["tier"] == "immediate" and i["evidence"] == "needs validation" for i in found))

    def test_general_curve_library_needs_validation_not_a_tier(self):
        self.write("proj/package.json", json.dumps({"dependencies": {"@noble/curves": "2.4.0"}}))
        found = [i for i in self.items(projects=[self.home / "proj"])["items"] if i["layer"] == "project dependency"]
        self.assertEqual(found[0]["tier"], "unknown")
        self.assertIn("which curves", found[0]["note"])

    def test_source_identifiers_are_candidates_with_a_file_and_line(self):
        self.write("app/server/auth.ts", "// sign tokens\nconst key = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });\n"
                                         "const alg = 'ES256';\n")
        self.write("app/src/pki.py", "curve = ec.SECP256R1()\n")
        self.write("app/src/seal.mjs", "const pair = generateKeyPairSync('x25519');\n")
        self.write("app/tests/test_keys.py", "key = Ed25519PrivateKey.generate()  # ed25519 fixture\n")
        report = self.items(projects=[self.home / "app"])
        found = [i for i in report["items"] if i["layer"] == "source identifier"]
        by_name = {(i["algorithm"], i["purpose"]): i for i in found}
        self.assertIn("~/app/server/auth.ts:2", by_name[("p-256", "named in source")]["location"])
        self.assertIn("~/app/src/pki.py:1", by_name[("p-256", "named in source")]["location"])
        self.assertEqual(by_name[("p-256", "named in source")]["count"], 2)
        self.assertEqual(by_name[("es256", "named in source")]["tier"], "transition")
        self.assertEqual(by_name[("x25519", "named in source")]["basis"], "class wording")
        self.assertIn(("ed25519", "named in a test or fixture"), by_name)
        for item in found:
            self.assertEqual((item["evidence"], item["ownership"]), ("needs validation", "project"))
            self.assertIn("call site", item["note"])

    def test_blocklists_acronyms_and_lookalike_names_are_not_matched(self):
        self.write("app/src/guard.py", 'BLOCKED = ["id_ed25519", "id_dsa", "id_ecdsa"]\nPATTERN = "DSA PRIVATE KEY"\n'
                                       "p256 = embed(dim=256)\n# DSA here means sparse attention\n")
        self.write("app/README.md", "We use ed25519 and prime256v1 everywhere.\n")
        report = self.items(projects=[self.home / "app"])
        self.assertEqual([i for i in report["items"] if i["layer"] == "source identifier"], [])

    def test_pairing_curve_named_in_source_is_an_immediate_candidate(self):
        self.write("app/src/proof.rs", "use ark_bls12_381::Bls12_381;\n")
        found = [i for i in self.items(projects=[self.home / "app"])["items"] if i["layer"] == "source identifier"]
        self.assertEqual([(i["algorithm"], i["tier"]) for i in found], [("pairing-friendly curve", "immediate")])

    def test_folder_of_repositories_separates_own_from_other_peoples(self):
        def repo(name, url):
            self.write(f"dev/{name}/.git/config", f'[remote "origin"]\n\turl = {url}\n' if url else "[core]\n")
            self.write(f"dev/{name}/src/sign.py", "curve = ec.SECP256R1()\n")
        repo("mine", "https://someone:EXAMPLE-NOT-A-SECRET@github.com/Example-Owner/mine.git")
        repo("mine-ssh", "git@github.com:example-owner/mine-ssh.git")
        repo("theirs", "https://github.com/upstream/theirs.git")
        repo("local-only", "")
        self.write("dev/group/nested/.git/config", '[remote "origin"]\n\turl = https://github.com/example-owner/nested\n')
        self.write("dev/group/nested/src/a.py", "curve = ec.SECP256R1()\n")
        report = inventory.build_report(home=self.home, run_commands=False, projects_under=[self.home / "dev"],
                                        owners=["example-owner"])
        found = sorted(i["location"].split("/")[2] for i in report["items"] if i["layer"] == "source identifier")
        self.assertEqual(found, ["group", "local-only", "mine", "mine-ssh"])
        text = json.dumps(report)
        self.assertNotIn("EXAMPLE-NOT-A-SECRET", text)
        self.assertNotIn("someone", text)
        self.assertTrue(any("1 repository" in gap and "other people" in gap and "not scanned" in gap
                            for gap in report["not_checked"]))
        self.assertEqual(report["repositories"], {"own": 3, "no remote": 1, "other people's": 1})

    def test_without_an_owner_every_repository_is_scanned_and_ownership_is_left_open(self):
        self.write("dev/a/.git/config", '[remote "origin"]\n\turl = https://github.com/upstream/a.git\n')
        self.write("dev/a/src/sign.py", "curve = ec.SECP256R1()\n")
        report = inventory.build_report(home=self.home, run_commands=False, projects_under=[self.home / "dev"])
        self.assertEqual(len([i for i in report["items"] if i["layer"] == "source identifier"]), 1)
        self.assertTrue(any("owner" in gap and "not told" in gap for gap in report["not_checked"]))

    def test_links_inside_a_project_are_not_followed(self):
        outside = Path(self.tmp.name).parent / "crypto-inventory-outside-fixture.py"
        outside.write_text("curve = ec.SECP256R1()\n", encoding="utf-8")
        self.addCleanup(outside.unlink)
        self.write("app/src/real.py", "x = 1\n")
        (self.home / "app" / "src" / "linked.py").symlink_to(outside)
        report = self.items(projects=[self.home / "app"])
        self.assertEqual([i for i in report["items"] if i["layer"] == "source identifier"], [])

    def test_installed_packages_inside_a_project_are_not_the_projects_code(self):
        self.write("app/src/own.py", "curve = ec.SECP256R1()\n")
        self.write("app/.venv-push/pyvenv.cfg", "home = /usr/bin\n")
        self.write("app/.venv-push/lib/python3.12/site-packages/jwt/algorithms.py", 'ALG = "ES256"\n')
        self.write("app/odd-env/pyvenv.cfg", "home = /usr/bin\n")
        self.write("app/odd-env/lib/thing.py", 'ALG = "ES256"\n')
        self.write("app/.build/checkouts/swift-crypto/Ed25519.swift", "enum Ed25519 {}\n")
        self.write("app/site/wp-includes/sodium_compat/X25519.php", "class X25519 {}\n")
        self.write("app/.claude/worktrees/copy/src/own.py", "curve = ec.SECP256R1()\n")
        found = [i for i in self.items(projects=[self.home / "app"])["items"] if i["layer"] == "source identifier"]
        self.assertEqual([(i["algorithm"], i["count"], i["location"]) for i in found], [("p-256", 1, "~/app/src/own.py:1")])

    def test_vendored_and_fixture_folders_are_skipped(self):
        self.write("proj/node_modules/dep/package.json", json.dumps({"dependencies": {"snarkjs": "0.7.0"}}))
        self.write("proj/examples/scenarios/s1/package.json", json.dumps({"dependencies": {"snarkjs": "0.7.0"}}))
        self.assertEqual([i for i in self.items(projects=[self.home / "proj"])["items"] if i["layer"] == "project dependency"], [])

    def test_vpn_configuration_group_is_flagged_without_printing_secrets(self):
        self.write("proj/ipsec.conf", "conn office\n  ike=aes256-sha256-modp2048s256\n  esp=aes256gcm16\n  secret=EXAMPLE-NOT-A-SECRET\n")
        report = self.items(projects=[self.home / "proj"])
        found = [i for i in report["items"] if i["layer"] == "vpn configuration"]
        self.assertEqual(found[0]["tier"], "immediate")
        self.assertNotIn("EXAMPLE-NOT-A-SECRET", json.dumps(report))


class ReportTests(Fixture):
    def test_report_never_claims_clean_and_always_lists_what_was_not_checked(self):
        report = self.items()
        self.assertEqual(report["items"], [])
        self.assertIn("candidates", report["summary"])
        self.assertNotRegex(report["summary"].lower(), r"\b(is|are) (secure|safe)\b|all clear|nothing to worry")
        joined = " ".join(report["not_checked"]).lower()
        for gap in ("negotiat", "passkey", "account", "private key"):
            self.assertIn(gap, joined)

    def test_paths_are_reported_relative_to_home(self):
        self.write(".ssh/id_ed25519.pub", ED25519 + "\n")
        self.assertNotIn(str(self.home), json.dumps(self.items()))

    def test_text_output_orders_immediate_first(self):
        self.write(".ssh/id_ed25519.pub", ED25519 + "\n")
        self.write(".ssh/old.pub", DSA + "\n")
        text = inventory.render_text(self.items())
        self.assertLess(text.index("Mitigate immediately"), text.index("Transition"))
        self.assertIn("Not checked", text)

    def test_command_line_runs_offline_and_emits_json(self):
        self.write(".ssh/id_ed25519.pub", ED25519 + "\n")
        done = subprocess.run([sys.executable, str(SCRIPT), "--home", str(self.home), "--no-commands", "--json"],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(done.stdout)
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["items"][0]["algorithm"], "ssh-ed25519")

    def test_script_has_no_network_or_write_calls(self):
        source = SCRIPT.read_text(encoding="utf-8")
        for forbidden in ("urllib", "socket", "http.client", "requests", ".write_text(", "os.remove", "shutil.rmtree", "shell=True"):
            self.assertNotIn(forbidden, source, forbidden)


if __name__ == "__main__":
    unittest.main()
