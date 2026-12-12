"""The APK must work with no computer, no server and no network.

These tests exercise the JavaScript engine the phone runs, using node.
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WWW = ROOT / "mobile" / "www"
NODE = shutil.which("node")

HARNESS = r"""
global.window = global;
global.localStorage = {getItem(){return null}, setItem(){}};
global.document = {querySelector(){return {}}, createElement(){return {
  style:{}, classList:{add(){},remove(){}}, appendChild(c){return c},
  setAttribute(){}, remove(){}};}, addEventListener(){}, body:{appendChild(){}}};
global.setTimeout = (fn) => { fn(); return 0; };
require(WWW + "templates.js");
const E = require(WWW + "engine.js");
const Z = require(WWW + "zip.js");
const fs = require("fs");
const prompts = JSON.parse(process.argv[2]);
const out = {};
for (const [key, prompt] of Object.entries(prompts)) {
  const p = E.build(prompt);
  const entries = Object.keys(p.files).sort().map(r => [p.name + "/" + r, p.files[r]]);
  // The app appends a build manifest; do the same so counts match.
  entries.push([p.name + "/GENERATED-BY-SENTINEL.txt", "kind=" + p.kind]);
  const zip = Z.makeZip(entries);
  const target = process.argv[3] + "/" + key + ".zip";
  fs.writeFileSync(target, Buffer.from(zip));
  out[key] = { kind: p.kind, name: p.name, allowed: p.verdict.allowed,
               problems: p.verdict.problems, files: Object.keys(p.files).length,
               bytes: zip.length };
}
process.stdout.write(JSON.stringify(out));
"""

PROMPTS = {
    "web-app": "আমার দোকানের হিসাব রাখার অ্যাপ বানাও",
    "api": "build a REST API for invoices",
    "cli": "make a command line tool",
    "scraper": "make a scraper for prices",
    "automation": "make an automation script to organise files",
    "bot": "make a telegram bot",
    "desktop": "make a desktop expense tracker",
    "game": "make a snake game",
    "data": "make a data pipeline with a report",
    "pwa": "make an installable offline app",
    "tts": "বাংলা ভয়েস অ্যাপ বানাও",
    "library": "make a python library package",
    "encryption": "make an encryption tool",
    "password-manager": "make a password manager",
    "monitor": "make an uptime monitor",
    "license-tool": "make a license key generator for my product",
    "scanner": "make a scanner for my own website",
    "osint": "make an osint dns lookup tool",
}


@unittest.skipUnless(NODE, "node is required to test the on-device engine")
class OfflineEngineTests(unittest.TestCase):
    """Runs the exact JavaScript the APK loads."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        harness = Path(cls.tmp) / "harness.js"
        harness.write_text(HARNESS.replace("WWW", json.dumps(str(WWW) + "/")))
        run = subprocess.run(
            [NODE, str(harness), json.dumps(PROMPTS), cls.tmp],
            capture_output=True, text=True, timeout=120)
        if run.returncode != 0:
            raise AssertionError("phone engine failed:\n" + run.stderr[-2000:])
        cls.result = json.loads(run.stdout)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_all_18_archetypes_build_on_device(self):
        self.assertEqual(len(self.result), 18)
        for key, got in self.result.items():
            with self.subTest(project=key):
                self.assertEqual(got["kind"], key)
                self.assertTrue(got["allowed"], got["problems"])
                self.assertGreaterEqual(got["files"], 10)

    def test_bangla_prompt_still_builds(self):
        self.assertEqual(self.result["web-app"]["kind"], "web-app")
        self.assertEqual(self.result["tts"]["kind"], "tts")

    def test_zip_is_valid_and_complete(self):
        for key, got in self.result.items():
            with self.subTest(project=key):
                path = Path(self.tmp) / f"{key}.zip"
                self.assertTrue(zipfile.is_zipfile(path))
                with zipfile.ZipFile(path) as zf:
                    names = zf.namelist()
                    self.assertEqual(len(names), got["files"] + 1)  # + manifest txt
                    self.assertTrue(any(n.endswith("README.md") for n in names))
                    self.assertTrue(any(n.endswith("COMPLIANCE.md") for n in names))
                    bad = zf.testzip()
                    self.assertIsNone(bad, f"corrupt member: {bad}")

    def test_generated_python_parses(self):
        import ast
        for key in ("web-app", "api", "library", "encryption", "license-tool", "game"):
            with zipfile.ZipFile(Path(self.tmp) / f"{key}.zip") as zf:
                for name in zf.namelist():
                    if name.endswith(".py"):
                        with self.subTest(project=key, file=name):
                            ast.parse(zf.read(name).decode("utf-8"))

    def test_zip_is_stored_so_android_can_open_it(self):
        # Local file header magic 'PK\x03\x04' and end-of-central-directory
        # 'PK\x05\x06' — Android's Files app needs both.
        data = (Path(self.tmp) / "web-app.zip").read_bytes()
        self.assertTrue(data.startswith(b"PK\x03\x04"))
        self.assertIn(b"PK\x05\x06", data[-64:])


class BundleFreshnessTests(unittest.TestCase):
    def test_templates_js_matches_the_python_factory(self):
        # Use the interpreter running the tests — CI has no .venv.
        run = subprocess.run([sys.executable,
                              str(ROOT / "tools" / "check-mobile-bundle.py")],
                             capture_output=True, text=True, timeout=180)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main()
