"""Portable release and install boundaries; all package writes stay in temporary folders."""
import contextlib
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("capability", ROOT / "scripts/capability.py")
capability = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(capability)

SECRET_FILES = (
    "id_rsa", "id_ed25519", "id_ecdsa", "server.pem", "tls.key", "cert.p12", "cert.pfx", ".env", ".env.local",
    ".npmrc", ".pypirc", ".netrc", "credentials", "credentials.json", ".credentials", ".secrets", "references/ID_RSA",
)
REFUSED_DIRS = (".venv", "node_modules", "__pycache__", "references/__pycache__")


def tree(folder: Path) -> dict:
    """Every path under folder with its bytes (None for directories; unreadable placeholders are not opened)."""
    return {p.relative_to(folder).as_posix(): p.read_bytes() if p.is_file() and os.access(p, os.R_OK) else None
            for p in sorted(folder.rglob("*"))}


class PortableTests(unittest.TestCase):
    """The real skill in this repository."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="security-remediation-portable-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = capability.config()

    def test_complete_install_is_idempotent(self):
        first = capability.install(self.config, self.root)
        self.assertFalse(first["unchanged"])
        self.assertTrue(capability.install(self.config, self.root)["unchanged"])
        target = Path(first["installed"])
        self.assertEqual(capability.installed_map(target), capability.file_map(self.config))

    def test_conflict_refusal_preserves_edits(self):
        target = Path(capability.install(self.config, self.root)["installed"])
        (target / "SKILL.md").write_text("local change\n")
        with self.assertRaisesRegex(ValueError, "Existing skill differs"):
            capability.install(self.config, self.root)
        self.assertEqual((target / "SKILL.md").read_text(), "local change\n")

    def test_explicit_replace_retains_backup(self):
        target = Path(capability.install(self.config, self.root)["installed"])
        (target / "SKILL.md").write_text("local change\n")
        result = capability.install(self.config, self.root, replace=True)
        self.assertEqual((Path(result["backup"]) / capability.BACKUP_MANIFEST).read_text(), "local change\n")
        self.assertEqual(capability.installed_map(target), capability.file_map(self.config))

    def test_symlink_destination_is_rejected(self):
        outside = self.root / "other"
        outside.mkdir()
        (self.root / capability.package_name(self.config)).symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlink"):
            capability.install(self.config, self.root)
        self.assertEqual(list(outside.iterdir()), [])

    def test_export_is_deterministic_complete_and_safe(self):
        first, second = self.root / "a.zip", self.root / "b.zip"
        capability.export(self.config, first)
        capability.export(self.config, second)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with ZipFile(first) as archive:
            expected = capability.file_map(self.config)
            prefix = capability.package_name(self.config) + "/"
            self.assertEqual(set(archive.namelist()), {prefix + name for name in expected})
            self.assertTrue(all(archive.read(prefix + name) == data for name, data in expected.items()))
            self.assertFalse(any("__pycache__" in name or name.endswith(".pyc") for name in archive.namelist()))
        with self.assertRaisesRegex(ValueError, "already exists"):
            capability.export(self.config, first)

    def test_install_source_overlap_is_rejected(self):
        source = capability.skill_root(self.config)
        with self.assertRaisesRegex(ValueError, "overlap"):
            capability.install(self.config, source.parent)


class FixtureCase(unittest.TestCase):
    """A small valid package in a temporary folder, so broken variants can be built safely."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="capability-fixture-")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "repo"
        self.dest = self.base / "dest"
        self.dest.mkdir()
        self.source = self.root / "skills" / "demo-skill"
        (self.source / "references").mkdir(parents=True)
        (self.source / "tools").mkdir()
        self.meta = {"id": "demo-skill", "display_name": "Demo", "kind": "skill", "promise": "Demo.",
                     "skill_path": "skills/demo-skill"}
        self.write_meta()
        (self.source / "SKILL.md").write_text(
            "---\nname: demo-skill\ndescription: Demo. USE WHEN testing.\n---\n\n# Demo\n\n"
            "See [the workflow](references/workflow.md).\n", encoding="utf-8")
        (self.source / "LICENSE").write_text("MIT\n", encoding="utf-8")
        (self.source / "references" / "workflow.md").write_text("# Workflow\n\nBack to [the skill](../SKILL.md).\n", encoding="utf-8")
        script = self.source / "tools" / "run.sh"
        script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        script.chmod(0o755)
        patcher = mock.patch.object(capability, "ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.config = capability.config()

    def write_meta(self, **changes):
        self.meta.update(changes)
        (self.root / "capability.json").write_text(json.dumps(self.meta), encoding="utf-8")

    def assert_nothing_shipped(self, pattern):
        """Doctor, install and export all refuse, and neither destination nor source changes."""
        before = tree(self.source)
        for action in (lambda: capability.doctor(self.config),
                       lambda: capability.install(self.config, self.dest),
                       lambda: capability.install(self.config, self.dest, replace=True),
                       lambda: capability.export(self.config, self.dest / "out.zip")):
            with self.assertRaisesRegex(ValueError, pattern):
                action()
        self.assertEqual(list(self.dest.iterdir()), [])
        self.assertEqual(tree(self.source), before)


class SourceGuardTests(FixtureCase):
    def test_valid_fixture_ships_expected_files(self):
        self.assertEqual(sorted(capability.file_map(self.config)), ["LICENSE", "SKILL.md", "references/workflow.md", "tools/run.sh"])
        self.assertEqual(capability.doctor(self.config)["portable_files"], 4)

    def test_secret_like_files_are_refused_by_name_without_being_opened(self):
        for name in SECRET_FILES:
            with self.subTest(name=name):
                path = self.source / name
                path.touch()
                path.chmod(0)  # opening it would raise PermissionError, not the expected refusal
                try:
                    self.assert_nothing_shipped("credential file in portable package: " + name.replace(".", r"\."))
                finally:
                    path.unlink()

    def test_virtualenv_and_cache_directories_are_refused(self):
        for name in REFUSED_DIRS:
            with self.subTest(name=name):
                folder = self.source / name
                folder.mkdir()
                (folder / "module.pyc").touch()
                try:
                    self.assert_nothing_shipped("cache directory in portable package: " + name.replace(".", r"\."))
                finally:
                    (folder / "module.pyc").unlink()
                    folder.rmdir()

    def test_ordinary_names_near_the_denylist_are_accepted(self):
        for name in ("environment.md", "id_rsa.pub", "keys.md", "references/pem-notes.md"):
            (self.source / name).write_text("public\n", encoding="utf-8")
        self.assertEqual(capability.doctor(self.config)["portable_files"], 8)

    def test_installed_copy_holding_a_secret_like_file_never_matches(self):
        target = Path(capability.install(self.config, self.dest)["installed"])
        secret = target / ".env"
        secret.touch()
        secret.chmod(0)
        self.assertIsNone(capability.installed_map(target))
        with self.assertRaisesRegex(ValueError, "Existing skill differs"):
            capability.install(self.config, self.dest)

    def test_symlink_inside_source_is_refused(self):
        (self.source / "references" / "alias.md").symlink_to(self.source / "LICENSE")
        self.assert_nothing_shipped("contains a symlink: references/alias.md")

    def test_symlinked_skill_root_is_refused(self):
        real = self.root / "skills" / "real"
        self.source.rename(real)
        self.source.symlink_to(real, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "must not be a symlink"):
            capability.portable_files(self.config)

    def test_skill_path_must_stay_inside_the_repository(self):
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "SKILL.md").write_text("x\n")
        (outside / "LICENSE").write_text("x\n")
        self.write_meta(skill_path="../outside")
        with self.assertRaisesRegex(ValueError, "escapes its package"):
            capability.portable_files(capability.config())

    def test_skill_path_must_not_be_the_repository_root(self):
        self.write_meta(skill_path="skills/demo-skill/../..")
        with self.assertRaisesRegex(ValueError, "own folder"):
            capability.portable_files(capability.config())

    def test_exactly_one_root_manifest_is_required(self):
        (self.source / "references" / "SKILL.md").write_text("second\n")
        self.assert_nothing_shipped("exactly one canonical SKILL.md")
        (self.source / "references" / "SKILL.md").unlink()
        (self.source / "SKILL.md").unlink()
        self.assert_nothing_shipped("exactly one canonical SKILL.md")

    def test_license_is_required(self):
        (self.source / "LICENSE").unlink()
        self.assert_nothing_shipped("must carry its license")

    def test_missing_link_targets_are_refused_and_name_the_file(self):
        cases = {
            "[x](references/gone.md)": "gone.md",
            '[x](references/gone.md "Title")': "gone.md",
            "![x](<references/gone.png>)": "gone.png",
            "[x][ref]\n\n[ref]: references/gone.md": "gone.md",
            '<img src="references/gone.png">': "gone.png",
        }
        original = (self.source / "SKILL.md").read_text(encoding="utf-8")
        for link, missing in cases.items():
            with self.subTest(link=link):
                (self.source / "SKILL.md").write_text(original + "\n" + link + "\n", encoding="utf-8")
                self.assert_nothing_shipped("Missing installed reference: references/" + missing + r" \(linked from SKILL\.md\)")

    def test_link_escaping_the_package_is_refused(self):
        with (self.source / "references" / "workflow.md").open("a", encoding="utf-8") as handle:
            handle.write("\n[capability](../../../capability.json)\n")
        self.assert_nothing_shipped("escapes its package")

    def test_links_shown_as_code_or_comments_are_not_checked(self):
        with (self.source / "SKILL.md").open("a", encoding="utf-8") as handle:
            handle.write("\n```markdown\n[example](does/not/exist.md)\n```\n\n`[inline](nope.md)`\n\n<!-- [old](removed.md) -->\n"
                         "\n[web](https://example.com/x.md) [anchor](#demo) [note][^1]\n\n[^1]: footnote text\n")
        self.assertEqual(capability.doctor(self.config)["portable_method"], "valid")

    def test_non_utf8_markdown_is_refused_by_name(self):
        (self.source / "references" / "bad.md").write_bytes(b"\xff\xfe")
        self.assert_nothing_shipped("not UTF-8 text: references/bad.md")

    def test_config_requires_fields_and_a_safe_id(self):
        for key in ("id", "display_name", "kind", "promise", "skill_path"):
            with self.subTest(missing=key):
                saved = self.meta.pop(key)
                self.write_meta()
                with self.assertRaisesRegex(ValueError, "Missing capability field: " + key):
                    capability.config()
                self.meta[key] = saved
        (self.root / "capability.json").write_text("[]", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "JSON object"):
            capability.config()
        for bad in ("../x", "Demo", "demo skill", "demo/skill", "-demo", "demo.backup"):
            with self.subTest(id=bad):
                self.write_meta(id=bad)
                with self.assertRaisesRegex(ValueError, "not a safe folder name"):
                    capability.config()

    def test_main_reports_one_line_and_exit_code(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.argv", ["capability.py", "doctor"]), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(capability.main(), 0)
        self.assertEqual(json.loads(out.getvalue())["capability"], "demo-skill")
        (self.source / "id_rsa").touch()
        for argv in (["doctor"], ["install", "--dest", str(self.dest)], ["export", "--output", str(self.dest / "o.zip")]):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch("sys.argv", ["capability.py", *argv]), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(capability.main(), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(err.getvalue().strip(), "Environment or credential file in portable package: id_rsa")
        self.assertEqual(list(self.dest.iterdir()), [])


class OverlapTests(FixtureCase):
    def case_alias(self):
        """The source spelled with different case, or skip where that is another path."""
        alias = self.source.parent / self.source.name.upper()
        if not alias.exists():
            self.skipTest("filesystem is case-sensitive: a case-variant path is a different folder, not the source")
        return alias

    def blind_strings(self):
        """Make the spelling-based overlap comparison miss, leaving only filesystem identity."""
        return mock.patch.object(capability, "spelled_inside", return_value=False)

    def test_contains_judges_identity_not_spelling(self):
        alias = self.base / "alias"
        alias.symlink_to(self.source, target_is_directory=True)
        self.assertFalse((alias / "references" / "new").is_relative_to(self.source))
        self.assertTrue(capability.contains(self.source, alias))
        self.assertTrue(capability.contains(self.source, alias / "references" / "not-yet" / "there.zip"))
        self.assertTrue(capability.contains(self.root, self.source))
        self.assertFalse(capability.contains(self.source, self.root))
        self.assertFalse(capability.contains(self.source, self.dest / "demo-skill"))
        self.assertFalse(capability.contains(self.dest / "missing", self.source))

    def test_install_overlap_is_rejected_by_identity(self):
        before = tree(self.root)
        for dest in (self.source / "references", self.source, self.source.parent):
            with self.subTest(dest=dest), self.blind_strings():
                with self.assertRaisesRegex(ValueError, "overlap"):
                    capability.install(self.config, dest, replace=True)
        self.assertEqual(tree(self.root), before)

    def test_install_target_that_would_swallow_the_source_is_rejected(self):
        nested = self.source / "demo-skill"
        nested.mkdir()
        for name in ("SKILL.md", "LICENSE", "references", "tools"):
            (self.source / name).rename(nested / name)
        self.write_meta(skill_path="skills/demo-skill/demo-skill")
        config = capability.config()
        before = tree(self.root)
        with self.assertRaisesRegex(ValueError, "overlap"):
            capability.install(config, self.root / "skills", replace=True)
        with self.blind_strings(), self.assertRaisesRegex(ValueError, "overlap"):
            capability.install(config, self.root / "skills", replace=True)
        self.assertEqual(tree(self.root), before)

    def test_install_overlap_is_rejected_without_blinding(self):
        before = tree(self.root)
        for dest in (self.source / "references", self.source, self.source.parent):
            with self.subTest(dest=dest), self.assertRaisesRegex(ValueError, "overlap"):
                capability.install(self.config, dest, replace=True)
        self.assertEqual(tree(self.root), before)

    def test_install_overlap_is_rejected_regardless_of_case(self):
        alias = self.case_alias()
        before = tree(self.root)
        for dest in (alias / "references", alias, alias.parent.parent / "SKILLS"):
            with self.subTest(dest=dest), self.assertRaisesRegex(ValueError, "overlap"):
                capability.install(self.config, dest, replace=True)
        self.assertEqual(tree(self.root), before)

    def test_export_into_source_is_rejected(self):
        before = tree(self.root)
        for output in (self.source / "out.zip", self.source / "references" / "new" / "out.zip"):
            with self.subTest(output=output), self.assertRaisesRegex(ValueError, "outside the portable source"):
                capability.export(self.config, output)
        self.assertEqual(tree(self.root), before)

    def test_export_into_source_is_rejected_by_identity(self):
        before = tree(self.root)
        for output in (self.source / "out.zip", self.source / "references" / "new" / "out.zip"):
            with self.subTest(output=output), self.blind_strings():
                with self.assertRaisesRegex(ValueError, "outside the portable source"):
                    capability.export(self.config, output)
        self.assertEqual(tree(self.root), before)

    def test_export_into_source_is_rejected_regardless_of_case(self):
        alias = self.case_alias()
        before = tree(self.root)
        for output in (alias / "out.zip", alias / "REFERENCES" / "out.zip"):
            with self.subTest(output=output), self.assertRaisesRegex(ValueError, "outside the portable source"):
                capability.export(self.config, output)
        self.assertEqual(tree(self.root), before)

    def test_export_beside_the_source_is_allowed(self):
        result = capability.export(self.config, self.root / "skills" / "demo-skill.zip")
        self.assertEqual(result["files"], 4)


class ExportTests(FixtureCase):
    def test_archive_has_fixed_dates_modes_and_no_junk(self):
        (self.source / ".DS_Store").write_bytes(b"junk")
        (self.source / "references" / ".DS_Store").write_bytes(b"junk")
        (self.source / ".pytest_cache").mkdir()
        (self.source / ".pytest_cache" / "state").write_bytes(b"junk")
        first = capability.export(self.config, self.dest / "a.zip")
        os.utime(self.source / "SKILL.md", (1, 1))
        with mock.patch("time.time", return_value=4102444800.0), mock.patch("time.localtime", return_value=(2100, 1, 1, 0, 0, 0, 4, 1, 0)):
            second = capability.export(self.config, self.dest / "b.zip")
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertEqual((self.dest / "a.zip").read_bytes(), (self.dest / "b.zip").read_bytes())
        with ZipFile(self.dest / "a.zip") as archive:
            modes = {info.filename: info.external_attr >> 16 for info in archive.infolist()}
            self.assertEqual({info.date_time for info in archive.infolist()}, {capability.ARCHIVE_DATE})
        self.assertEqual(modes, {"demo-skill/LICENSE": 0o100644, "demo-skill/SKILL.md": 0o100644,
                                 "demo-skill/references/workflow.md": 0o100644, "demo-skill/tools/run.sh": 0o100755})
        self.assertEqual(sorted(p.name for p in self.dest.iterdir()), ["a.zip", "b.zip"])

    def test_executable_bit_is_normalised_not_copied(self):
        (self.source / "tools" / "run.sh").chmod(0o700)
        (self.source / "LICENSE").chmod(0o600)
        self.assertEqual(capability.file_modes(self.config),
                         {"LICENSE": 0o644, "SKILL.md": 0o644, "references/workflow.md": 0o644, "tools/run.sh": 0o755})

    def test_existing_output_is_never_replaced(self):
        output = self.dest / "out.zip"
        output.write_bytes(b"theirs")
        with self.assertRaisesRegex(ValueError, "already exists"):
            capability.export(self.config, output)
        self.assertEqual(tree(self.dest), {"out.zip": b"theirs"})

    def test_symlink_or_folder_at_the_output_path_is_refused(self):
        elsewhere = self.base / "elsewhere.zip"
        (self.dest / "dangling.zip").symlink_to(elsewhere)
        (self.dest / "folder.zip").mkdir()
        for name in ("dangling.zip", "folder.zip"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "already exists"):
                capability.export(self.config, self.dest / name)
        self.assertFalse(elsewhere.exists())
        self.assertTrue((self.dest / "dangling.zip").is_symlink())
        self.assertEqual(sorted(p.name for p in self.dest.iterdir()), ["dangling.zip", "folder.zip"])

    def test_output_created_during_export_is_not_deleted(self):
        """Another process creates the output after the first existence check (audit reproduction)."""
        output = self.dest / "out.zip"
        real, calls = capability.skill_root, []

        def racing(data):
            calls.append(1)
            if len(calls) == 3:
                output.write_bytes(b"theirs")
            return real(data)

        with mock.patch.object(capability, "skill_root", side_effect=racing):
            with self.assertRaises((ValueError, FileExistsError)):
                capability.export(self.config, output)
        self.assertGreaterEqual(len(calls), 3)
        self.assertEqual(tree(self.dest), {"out.zip": b"theirs"})

    def test_output_created_at_the_last_moment_is_not_clobbered(self):
        output = self.dest / "out.zip"
        real = os.link

        def racing(src, dst, **kwargs):
            output.write_bytes(b"theirs")
            return real(src, dst, **kwargs)

        with mock.patch.object(capability.os, "link", side_effect=racing):
            with self.assertRaisesRegex(ValueError, "already exists"):
                capability.export(self.config, output)
        self.assertEqual(tree(self.dest), {"out.zip": b"theirs"})

    def test_filesystem_without_hard_links_refuses_without_clobbering(self):
        unsupported = OSError(errno.ENOTSUP, "hard links not supported")
        with mock.patch.object(capability.os, "link", side_effect=unsupported):
            with self.assertRaisesRegex(ValueError, "atomic"):
                capability.export(self.config, self.dest / "a.zip")
        self.assertEqual(list(self.dest.iterdir()), [])
        output = self.dest / "out.zip"

        def racing(src, dst, **kwargs):
            output.write_bytes(b"theirs")
            raise unsupported

        with mock.patch.object(capability.os, "link", side_effect=racing):
            with self.assertRaisesRegex(ValueError, "atomic"):
                capability.export(self.config, output)
        self.assertEqual(output.read_bytes(), b"theirs")
        self.assertEqual(sorted(p.name for p in self.dest.iterdir()), ["out.zip"])

    def test_failed_export_leaves_no_partial_file(self):
        (self.dest / "bystander.zip").write_bytes(b"theirs")
        with mock.patch.object(capability.zipfile.ZipFile, "writestr", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(OSError, "disk full"):
                capability.export(self.config, self.dest / "out.zip")
        self.assertEqual(tree(self.dest), {"bystander.zip": b"theirs"})


class InstallTests(FixtureCase):
    def manifests(self):
        return sorted(p.relative_to(self.dest).as_posix() for p in self.dest.rglob("SKILL.md"))

    def test_install_keeps_the_executable_bit(self):
        target = Path(capability.install(self.config, self.dest)["installed"])
        self.assertTrue(os.access(target / "tools" / "run.sh", os.X_OK))
        self.assertEqual((target / "tools" / "run.sh").stat().st_mode & 0o100, 0o100)
        self.assertEqual((target / "SKILL.md").stat().st_mode & 0o111, 0)
        self.assertEqual([p.name for p in self.dest.iterdir()], ["demo-skill"])

    def test_replace_backup_cannot_load_as_a_second_skill(self):
        target = Path(capability.install(self.config, self.dest)["installed"])
        for edit in ("first local change\n", "second local change\n"):
            (target / "SKILL.md").write_text(edit)
            (target / "references" / "SKILL.md").write_text("nested " + edit)
            result = capability.install(self.config, self.dest, replace=True)
            backup = Path(result["backup"])
            self.assertEqual(backup.parent, self.dest)
            self.assertTrue(backup.name.startswith("demo-skill.backup-"))
            self.assertEqual((backup / capability.BACKUP_MANIFEST).read_text(), edit)
            self.assertEqual((backup / "references" / capability.BACKUP_MANIFEST).read_text(), "nested " + edit)
            self.assertEqual((backup / "LICENSE").read_text(), "MIT\n")
        self.assertEqual(self.manifests(), ["demo-skill/SKILL.md"])
        self.assertEqual(len([p for p in self.dest.iterdir() if ".backup-" in p.name]), 2)
        self.assertEqual(capability.installed_map(target), capability.file_map(self.config))

    def test_failed_replace_restores_the_existing_copy(self):
        target = Path(capability.install(self.config, self.dest)["installed"])
        (target / "SKILL.md").write_text("local change\n")
        (target / "mine.txt").write_text("keep\n")
        before = tree(target)
        real = Path.rename

        def failing(path, new):
            if path.parent.name.startswith(".demo-skill-install-"):
                raise OSError("swap failed")
            return real(path, new)

        with mock.patch.object(Path, "rename", autospec=True, side_effect=failing):
            with self.assertRaisesRegex(OSError, "swap failed"):
                capability.install(self.config, self.dest, replace=True)
        self.assertEqual(tree(target), before)
        self.assertEqual([p.name for p in self.dest.iterdir()], ["demo-skill"])

    def test_symlink_in_installed_copy_is_never_treated_as_identical(self):
        target = Path(capability.install(self.config, self.dest)["installed"])
        elsewhere = self.base / "elsewhere.md"
        elsewhere.write_bytes((target / "SKILL.md").read_bytes())
        (target / "SKILL.md").unlink()
        (target / "SKILL.md").symlink_to(elsewhere)
        self.assertIsNone(capability.installed_map(target))
        with self.assertRaisesRegex(ValueError, "Existing skill differs"):
            capability.install(self.config, self.dest)
        self.assertTrue((target / "SKILL.md").is_symlink())

    def test_junk_in_installed_copy_does_not_break_idempotence(self):
        target = Path(capability.install(self.config, self.dest)["installed"])
        (target / ".DS_Store").write_bytes(b"junk")
        (target / "__pycache__").mkdir()
        (target / "__pycache__" / "x.pyc").write_bytes(b"junk")
        self.assertTrue(capability.install(self.config, self.dest)["unchanged"])

    def test_case_variant_refused_and_omitted_dirs_are_handled(self):
        venv = self.source / "VENV"
        venv.mkdir()
        (venv / "junk.py").write_text("x = 1\n", encoding="utf-8")
        self.assert_nothing_shipped("cache directory in portable package")
        venv.joinpath("junk.py").unlink()
        venv.rmdir()

        git = self.source / ".GIT"
        git.mkdir()
        (git / "config").write_text("[core]\n", encoding="utf-8")
        self.assertNotIn(".GIT/config", capability.file_map(self.config))

    def test_uppercase_markdown_links_and_case_variant_manifests_are_checked(self):
        guide = self.source / "GUIDE.MD"
        guide.write_text("[escape](../../../../etc/passwd)\n", encoding="utf-8")
        self.assert_nothing_shipped("escapes its package")
        guide.unlink()

        nested = self.source / "references" / "skill.md"
        nested.write_text("# nested\n", encoding="utf-8")
        self.assert_nothing_shipped("exactly one canonical SKILL.md")
        nested.unlink()

    def test_links_to_omitted_files_or_directories_are_refused(self):
        (self.source / ".DS_Store").write_bytes(b"junk")
        saved = (self.source / "SKILL.md").read_text(encoding="utf-8")
        (self.source / "SKILL.md").write_text(saved + "\n[junk](.DS_Store)\n", encoding="utf-8")
        self.assert_nothing_shipped("Missing installed reference")
        (self.source / ".DS_Store").unlink()

        (self.source / "SKILL.md").write_text(saved + "\n[dir](references)\n", encoding="utf-8")
        self.assert_nothing_shipped("Missing installed reference")
        (self.source / "SKILL.md").write_text(saved, encoding="utf-8")

    def test_intermediate_symlink_in_skill_path_is_refused(self):
        (self.root / "sym_skills").symlink_to(self.root / "skills", target_is_directory=True)
        self.write_meta(skill_path="sym_skills/demo-skill")
        with self.assertRaisesRegex(ValueError, "must not be a symlink"):
            capability.portable_files(capability.config())

    def test_failed_replace_rollback_never_promotes_preexisting_backup_manifest(self):
        target = Path(capability.install(self.config, self.dest)["installed"])
        (target / "SKILL.md").write_text("local change\n", encoding="utf-8")
        (target / "references" / capability.BACKUP_MANIFEST).write_text("disabled\n", encoding="utf-8")
        before = tree(target)
        real = Path.rename

        def failing(path, new):
            if path.parent.name.startswith(".demo-skill-install-"):
                raise OSError("swap failed")
            return real(path, new)

        with mock.patch.object(Path, "rename", autospec=True, side_effect=failing):
            with self.assertRaisesRegex(OSError, "swap failed"):
                capability.install(self.config, self.dest, replace=True)
        self.assertEqual(tree(target), before)
        self.assertFalse((target / "references" / "SKILL.md").exists())
        self.assertTrue((target / "references" / capability.BACKUP_MANIFEST).is_file())


if __name__ == "__main__":
    unittest.main()
