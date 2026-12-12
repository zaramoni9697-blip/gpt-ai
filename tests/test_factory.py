import ast
import unittest

from sentinel.factory import detect, prepare
from sentinel.factory_build import build


PROMPTS = {
    "web-app": "make me a shop app with login and csv export",
    "api": "build a REST API for invoices",
    "cli": "make a command line tool",
    "scraper": "make a scraper for product prices",
    "automation": "make an automation script to organise files",
    "bot": "build a telegram bot",
    "desktop": "make a desktop expense tracker",
    "game": "make a snake game",
    "data": "make a data pipeline with a report",
    "pwa": "make an installable mobile app",
    "tts": "বাংলা ভয়েস অ্যাপ বানাও",
    "library": "make a python library package",
    "encryption": "make an encryption tool",
    "password-manager": "make a password manager",
    "monitor": "make an uptime monitor",
    "license-tool": "make a license key generator for my product",
    "scanner": "make a scanner for my own website",
    "osint": "make an osint dns tool",
}


class FactoryTests(unittest.TestCase):
    def test_every_archetype_builds_clean(self):
        for expected, prompt in PROMPTS.items():
            with self.subTest(expected=expected):
                result = build(prompt)
                self.assertEqual(result["kind"], expected)
                self.assertTrue(result["verdict"]["allowed"],
                                result["verdict"]["problems"])
                self.assertGreaterEqual(len(result["files"]), 10)

    def test_all_python_parses(self):
        for expected, prompt in PROMPTS.items():
            result = build(prompt)
            for path, content in result["files"].items():
                if path.endswith(".py"):
                    with self.subTest(project=expected, path=path):
                        ast.parse(content)

    def test_every_project_has_furniture(self):
        for expected, prompt in PROMPTS.items():
            files = build(prompt)["files"]
            for required in ("README.md", "COMPLIANCE.md", ".gitignore",
                             "requirements.txt", "Dockerfile", "LICENSE"):
                with self.subTest(project=expected, file=required):
                    self.assertIn(required, files)

    def test_no_unsafe_paths(self):
        for prompt in PROMPTS.values():
            for path in build(prompt)["files"]:
                self.assertNotIn("..", path.split("/"))
                self.assertFalse(path.startswith("/"))

    def test_voice_does_not_match_invoices(self):
        self.assertEqual(detect("build a REST API for invoices").id, "api")

    def test_lawyer_mode_still_refuses_malware(self):
        from sentinel.assistant import _refusal
        text = _refusal("ransomware").lower()
        self.assertIn("instead", text)
        self.assertIn("next step", text)

    def test_grey_projects_ship_compliance(self):
        for prompt in ("make a scraper", "make a scanner for my site",
                       "make an osint tool"):
            files = build(prompt)["files"]
            with self.subTest(prompt=prompt):
                self.assertIn("COMPLIANCE.md", files)
                body = files["COMPLIANCE.md"].lower()
                self.assertIn("lane", body)
                self.assertIn("- [ ]", files["COMPLIANCE.md"])


if __name__ == "__main__":
    unittest.main()
