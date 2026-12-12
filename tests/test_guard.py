import json
import tempfile
import unittest
from pathlib import Path

from sentinel import runner
from sentinel.scope import Scope


class RuntimeGuardTests(unittest.TestCase):
    """Prove the subprocess guard refuses out-of-scope connections."""

    def test_unscoped_connection_denied(self):
        src = (
            "import socket\n"
            "try:\n"
            "    socket.create_connection(('example.com', 443), timeout=3)\n"
            "    print('CONNECTED')\n"
            "except PermissionError as e:\n"
            "    print('DENIED')\n"
        )
        result = runner.run_script(src, timeout=20, argv=[])
        self.assertTrue(result.ok, result.stderr)
        self.assertIn("DENIED", result.stdout)
        self.assertNotIn("CONNECTED", result.stdout)

    def test_require_scope_helper(self):
        src = ("import sentinel_guard\n"
               "print(sentinel_guard.allowed_hosts())\n")
        result = runner.run_script(src, timeout=20, argv=[])
        self.assertTrue(result.ok, result.stderr)

    def test_timeout_enforced(self):
        result = runner.run_script("while True:\n    pass\n", timeout=2, argv=[])
        self.assertTrue(result.timed_out)
        self.assertFalse(result.ok)

    def test_exit_code_propagates(self):
        result = runner.run_script("raise SystemExit(7)\n", timeout=10, argv=[])
        self.assertEqual(result.exit_code, 7)


if __name__ == "__main__":
    unittest.main()
