import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
NAME = "auditing-agent-skills-for-adaptive-leakage"
SPEC = importlib.util.spec_from_file_location(
    "audit_skill_package", ROOT / NAME / "scripts" / "audit_skill_package.py"
)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


class SkillTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(dir=ROOT / "tests")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.package = self.root / "fixture-skill"
        self.package.mkdir()

    def write_header(self, header: str = "name: fixture-skill\ndescription: Revisión de fixtures.") -> None:
        (self.package / "SKILL.md").write_text(
            f"---\n{header}\n---\nDocumentación de scripts/sample.py.\n", encoding="utf-8"
        )

    def check(self) -> dict:
        return audit.audit_skill(self.root, Path(self.package.name))

    def test_package_itself(self) -> None:
        result = audit.audit_skill(ROOT, Path(NAME))
        self.assertTrue(result["schema_valid"])
        self.assertEqual(result["declared_author"], "urp-security-team")
        self.assertEqual(result["declared_license"], "Apache-2.0")
        self.assertEqual(len(result["files"]), 3)

    def test_valid_fixture_and_static_analysis_only(self) -> None:
        self.write_header()
        scripts = self.package / "scripts"
        scripts.mkdir()
        (scripts / "sample.py").write_text('raise AssertionError("solo datos")\n', encoding="utf-8")
        with patch("subprocess.run", side_effect=AssertionError("No ejecutar procesos")) as runner:
            result = self.check()
        self.assertEqual(result["status"], "no_indicators")
        self.assertIn("scripts/sample.py", result["files"])
        runner.assert_not_called()

    def test_syntax_and_missing_documentation_are_indicators(self) -> None:
        self.write_header()
        scripts = self.package / "scripts"
        scripts.mkdir()
        (scripts / "other.py").write_text("def broken(\n", encoding="utf-8")
        result = self.check()
        self.assertEqual(result["status"], "review_required")
        self.assertEqual({item["rule"] for item in result["findings"]},
                         {"script_no_documentado", "sintaxis_python"})

    def test_rejects_bad_identifier_and_yaml_aliases(self) -> None:
        for header in ("name: incorrect\ndescription: fixture",
                       "name: fixture-skill\ndescription: &text fixture\nother: *text"):
            with self.subTest(header=header):
                self.write_header(header)
                self.assertEqual(self.check()["status"], "blocked")

    def test_rejects_absolute_and_parent_paths(self) -> None:
        for target in (self.package, Path("../fixture-skill")):
            with self.subTest(target=target):
                self.assertEqual(audit.audit_skill(self.root, target)["status"], "blocked")

    def test_blocks_large_file(self) -> None:
        self.write_header()
        with patch.object(audit, "MAX_BYTES", 8):
            self.assertEqual(self.check()["status"], "blocked")

    def test_skipped_hidden_entries_count_toward_budget(self) -> None:
        self.write_header()
        scripts = self.package / "scripts"
        scripts.mkdir()
        for index in range(4):
            (scripts / f".hidden-{index}").touch()
        with patch.object(audit, "MAX_ENTRIES", 4):
            self.assertEqual(self.check()["status"], "blocked")

    def test_uppercase_python_extension_is_analyzed(self) -> None:
        self.write_header()
        scripts = self.package / "scripts"
        scripts.mkdir()
        (scripts / "sample.PY").write_text("def broken(\n", encoding="utf-8")
        self.assertIn("sintaxis_python", {item["rule"] for item in self.check()["findings"]})

    def test_blocks_hardlink_metadata_before_reading(self) -> None:
        self.write_header()
        target = self.package / "SKILL.md"
        actual = Path.lstat
        linked = SimpleNamespace(st_mode=actual(target).st_mode, st_nlink=2)
        with patch.object(Path, "lstat", autospec=True,
                          side_effect=lambda path: linked if path == target else actual(path)):
            result = self.check()
        self.assertEqual(result["status"], "blocked")
        self.assertIn("enlaces duros", result["reason"])

    def test_rejects_symlink_metadata(self) -> None:
        self.write_header()
        target = self.package / "SKILL.md"
        actual = Path.lstat

        original = actual(target)
        link_like = os.stat_result((audit.stat.S_IFLNK, *tuple(original)[1:]))
        with patch.object(Path, "lstat", autospec=True,
                          side_effect=lambda path: link_like if path == target else actual(path)):
            self.assertEqual(self.check()["status"], "blocked")
