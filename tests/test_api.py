import unittest

import app as appmod


class ApiContractTests(unittest.TestCase):
    def setUp(self):
        self.client = appmod.app.test_client()
        self.auth = {"Authorization": f"Bearer {appmod.TOKEN}"}

    def test_health_and_status_are_public(self):
        self.assertEqual(self.client.get("/api/status").status_code, 200)

    def test_mutations_require_token(self):
        r = self.client.post("/api/scope", json={"host": "scanme.nmap.org", "authorised": True})
        self.assertEqual(r.status_code, 401)
        r = self.client.post("/api/software/build", json={"request": "make an api"})
        self.assertEqual(r.status_code, 401)

    def test_bad_token_rejected(self):
        r = self.client.post("/api/scope", json={"host": "scanme.nmap.org", "authorised": True},
                             headers={"Authorization": "Bearer wrong"})
        self.assertEqual(r.status_code, 401)

    def test_scope_requires_attestation(self):
        r = self.client.post("/api/scope", json={"host": "scanme.nmap.org", "authorised": False},
                             headers=self.auth)
        self.assertEqual(r.status_code, 400)

    def test_private_hosts_never_enter_scope(self):
        for host in ("localhost", "127.0.0.1", "10.0.0.5", "169.254.169.254"):
            with self.subTest(host=host):
                r = self.client.post("/api/scope", json={"host": host, "authorised": True},
                                     headers=self.auth)
                self.assertEqual(r.status_code, 400)

    def test_software_build_endpoint(self):
        r = self.client.post("/api/software/build", json={"request": "make a web app"},
                             headers=self.auth)
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertIn("files", body)
        self.assertGreaterEqual(len(body["files"]), 2)

    def test_manifest_and_service_worker(self):
        m = self.client.get("/manifest.webmanifest")
        self.assertEqual(m.status_code, 200)
        self.assertIn("Sentinel", m.get_json()["name"])
        self.assertEqual(self.client.get("/sw.js").status_code, 200)

    def test_cors_allowlist(self):
        ok = self.client.get("/api/status", headers={"Origin": "https://zaramoni9697-blip.github.io"})
        self.assertEqual(ok.headers.get("Access-Control-Allow-Origin"),
                         "https://zaramoni9697-blip.github.io")
        bad = self.client.get("/api/status", headers={"Origin": "https://evil.example"})
        self.assertIsNone(bad.headers.get("Access-Control-Allow-Origin"))

    def test_project_zip_rejects_traversal(self):
        self.assertEqual(self.client.get("/api/projects/..%2F..%2Fetc.zip").status_code, 400)

    def test_report_download_name_validation(self):
        self.assertEqual(self.client.get("/api/reports/..%2Fsecret.md").status_code, 404)


if __name__ == "__main__":
    unittest.main()
