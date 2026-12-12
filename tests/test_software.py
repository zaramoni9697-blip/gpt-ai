import unittest

from sentinel import software
from sentinel.policy import review


class SoftwareBuilderTests(unittest.TestCase):
    def test_every_kind_builds_and_passes_policy(self):
        prompts = {
            "pwa": "Make an installable mobile app",
            "web-app": "Make a website with a form",
            "cli-tool": "Make a command line tool",
            "automation": "Make an automation script with dry-run",
            "scraper": "Make a scraper that monitors a page",
            "telegram-bot": "Make a telegram bot",
            "api": "Make a REST API",
        }
        for kind, prompt in prompts.items():
            with self.subTest(kind=kind):
                project = software.build(prompt)
                self.assertEqual(project.kind, kind)
                self.assertGreaterEqual(len(project.files), 2)
                verdict = software.validate(project)
                self.assertTrue(verdict["allowed"], verdict["problems"])

    def test_generated_python_is_valid_syntax(self):
        import ast
        for kind, prompt in (("api", "Make a REST API"), ("cli-tool", "Make a CLI tool"),
                             ("automation", "Make an automation script")):
            project = software.build(prompt)
            for path, content in project.files.items():
                if path.endswith(".py"):
                    with self.subTest(path=path):
                        ast.parse(content)

    def test_no_file_path_traversal(self):
        project = software.build("Make a REST API")
        for path in project.files:
            self.assertNotIn("..", path)
            self.assertFalse(path.startswith("/"))

    def test_api_template_runs(self):
        """The generated Flask API must import and serve /health."""
        import sys
        import tempfile
        from pathlib import Path
        project = software.build("Make a REST API", name="invoice-api")
        tmp = tempfile.mkdtemp()
        src = Path(tmp) / "app.py"
        src.write_text(project.files["app.py"])
        sys.path.insert(0, tmp)
        try:
            import importlib
            mod = importlib.import_module("app")
            client = mod.app.test_client()
            self.assertEqual(client.get("/health").json["status"], "ok")
            self.assertEqual(client.post("/api/items", json={}).status_code, 400)
        finally:
            sys.path.remove(tmp)

    def test_detects_security_scripts_as_not_software(self):
        from sentinel.assistant import _wants_software
        self.assertFalse(_wants_software("write a python script to inspect tls"))
        self.assertFalse(_wants_software("scan example.com for open ports"))
        self.assertTrue(_wants_software("make me a todo web app"))
        self.assertTrue(_wants_software("বাংলা ভয়েস অ্যাপ বানাও"))


if __name__ == "__main__":
    unittest.main()
