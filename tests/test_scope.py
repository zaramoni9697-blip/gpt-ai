import unittest

from sentinel.scope import Scope, ScopeError, parse_ports, resolve


class ScopePolicyTests(unittest.TestCase):
    def setUp(self):
        import tempfile, os
        self.tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        self.tmp.close()
        self.scope = Scope(self.tmp.name)
        self.scope.clear()

    def tearDown(self):
        import os
        os.unlink(self.tmp.name)

    def test_attestation_required(self):
        with self.assertRaises(ScopeError):
            self.scope.add("scanme.nmap.org", authorised=False)

    def test_private_and_loopback_blocked(self):
        for host in ("localhost", "127.0.0.1", "10.1.2.3", "192.168.1.1",
                     "169.254.169.254", "::1", "metadata.google.internal",
                     "printer.local", "intranet.internal"):
            with self.subTest(host=host):
                with self.assertRaises(ScopeError):
                    self.scope.add(host, authorised=True)

    def test_bare_host_validation(self):
        for host in ("http://example.com/x", "user@example.com", "exa mple.com", ""):
            with self.subTest(host=host):
                with self.assertRaises(ScopeError):
                    self.scope.add(host, authorised=True)

    def test_out_of_scope_check(self):
        with self.assertRaises(ScopeError):
            self.scope.check("example.com")

    def test_port_parsing(self):
        self.assertEqual(parse_ports("443, 80 22"), [22, 80, 443])
        self.assertEqual(parse_ports(None), [22, 80, 443, 8080, 8443])
        with self.assertRaises(ScopeError):
            parse_ports("0")
        with self.assertRaises(ScopeError):
            parse_ports("70000")
        with self.assertRaises(ScopeError):
            parse_ports(",".join(str(i) for i in range(1, 200)))

    def test_remove_and_persist(self):
        e = self.scope.add("scanme.nmap.org", authorised=True, ports=[443])
        self.assertEqual(e.host, "scanme.nmap.org")
        self.assertTrue(self.scope.remove("scanme.nmap.org"))
        self.assertEqual(self.scope.hosts(), [])


if __name__ == "__main__":
    unittest.main()
