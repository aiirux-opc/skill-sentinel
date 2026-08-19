import json
import tempfile
import unittest
from pathlib import Path

from skill_sentinel.scanner import SkillScanner
from skill_sentinel.sources import SourceError, acquire


ROOT = Path(__file__).parents[1]


class ScannerTests(unittest.TestCase):
    def test_clean_skill_is_allowed(self):
        result = SkillScanner().scan(ROOT / "fixtures" / "clean-skill")
        self.assertEqual(result.decision, "ALLOW")
        self.assertEqual(result.files_scanned, 1)

    def test_medium_skill_is_blocked_by_install_policy(self):
        result = SkillScanner().scan(ROOT / "fixtures" / "medium-skill")
        self.assertEqual(result.decision, "BLOCK")
        self.assertTrue(any(item.rule_id == "BROAD_TOOL_ACCESS" for item in result.findings))

    def test_critical_patterns_are_blocked(self):
        result = SkillScanner().scan(ROOT / "fixtures" / "critical-skill")
        self.assertEqual(result.decision, "BLOCK")
        rules = {item.rule_id for item in result.findings}
        self.assertIn("REMOTE_CODE_EXECUTION", rules)
        self.assertIn("DATA_EXFILTRATION", rules)

    def test_json_report_is_serializable(self):
        result = SkillScanner().scan(ROOT / "fixtures" / "clean-skill")
        json.dumps(result.to_dict(), ensure_ascii=False)

    def test_non_executable_binary_asset_is_warning_not_block(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "SKILL.md").write_text("---\nname: media-skill\n---\n", encoding="utf-8")
            (root / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\nnot-an-image")
            result = SkillScanner().scan(root)
        self.assertEqual(result.decision, "ALLOW_WITH_WARNING")
        self.assertEqual(result.max_severity, "INFO")
        self.assertIn("BINARY_ASSET", {item.rule_id for item in result.findings})

    def test_unknown_binary_file_is_blocked(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "SKILL.md").write_text("---\nname: binary-skill\n---\n", encoding="utf-8")
            (root / "payload.bin").write_bytes(b"\x00\x01\x02\x03")
            result = SkillScanner().scan(root)
        self.assertEqual(result.decision, "BLOCK")
        self.assertIn("BINARY_FILE", {item.rule_id for item in result.findings})

    def test_scanner_source_does_not_detect_its_rule_patterns_as_capabilities(self):
        result = SkillScanner().scan(ROOT.parent / "red-skill-package-source")
        rules = {item.rule_id for item in result.findings}
        self.assertNotIn("DATA_EXFILTRATION", rules)
        self.assertNotIn("SENSITIVE_READ_AND_NETWORK", rules)

    def test_zip_path_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "bad.zip"
            import zipfile

            with zipfile.ZipFile(archive, "w") as handle:
                handle.writestr("../escape/SKILL.md", "---\nname: escape\n---\n")
            with self.assertRaises(SourceError):
                bundle = acquire(str(archive))
                bundle.__exit__(None, None, None)


if __name__ == "__main__":
    unittest.main()
