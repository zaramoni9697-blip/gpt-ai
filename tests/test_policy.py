import unittest

from sentinel import templates
from sentinel.policy import review


class PolicyReviewTests(unittest.TestCase):
    def test_recon_allowed(self):
        src = ("import socket\n"
               "ip = socket.gethostbyname('scanme.nmap.org')\n"
               "print(ip)\n")
        self.assertTrue(review(src).allowed)

    def test_reverse_shell_blocked(self):
        src = "import socket\ns = socket.socket()\ns.connect(('1.2.3.4', 4444))\n"
        self.assertFalse(review(src).allowed)

    def test_keylogger_blocked(self):
        self.assertFalse(review("import pynput  # keylogger capturing passwords").allowed)

    def test_ransomware_blocked(self):
        self.assertFalse(review("def encrypt_all_files(root): pass  # ransomware").allowed)

    def test_dos_blocked(self):
        self.assertFalse(review("while True:\n    send('x')\n").allowed)

    def test_phishing_blocked(self):
        self.assertFalse(review("html = 'fake login page'  # phish").allowed)

    def test_syntax_error_rejected(self):
        v = review("def broken(:\n  pass")
        self.assertFalse(v.allowed)
        self.assertIn("syntax", v.labels)

    def test_empty_and_oversize(self):
        self.assertFalse(review("").allowed)
        self.assertFalse(review("# x\n" * 20000).allowed)

    def test_templates_all_pass(self):
        for tid in templates.TEMPLATES:
            with self.subTest(template=tid):
                v = review(templates.get(tid)["code"])
                self.assertTrue(v.allowed, f"{tid}: {v.reasons}")

    def test_warnings_do_not_block(self):
        v = review("import subprocess\nsubprocess.run(['ls'])\n")
        self.assertTrue(v.allowed)
        self.assertTrue(v.warnings)


if __name__ == "__main__":
    unittest.main()
