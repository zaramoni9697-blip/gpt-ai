import unittest

from sentinel import software


class LegacySoftwareApiTests(unittest.TestCase):
    """software.build is now a thin wrapper over the full factory."""

    def test_build_returns_a_project(self):
        p = software.build("make me a web app")
        self.assertTrue(p.files)
        self.assertGreaterEqual(len(p.files), 10)

    def test_validate_passes(self):
        p = software.build("make a telegram bot")
        verdict = software.validate(p)
        self.assertTrue(verdict["allowed"], verdict["problems"])

    def test_detects_security_scripts_as_not_software(self):
        from sentinel.assistant import _wants_software
        self.assertFalse(_wants_software("write a python script to inspect tls"))
        self.assertTrue(_wants_software("make me a todo web app"))
        self.assertTrue(_wants_software("বাংলা ভয়েস অ্যাপ বানাও"))


if __name__ == "__main__":
    unittest.main()
