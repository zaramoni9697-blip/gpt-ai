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


class FactoryApiTests(unittest.TestCase):
    """The factory endpoints: build a project, download it as one ZIP."""

    def setUp(self):
        import app as a
        self.c = a.app.test_client()
        self.tok = a.TOKEN
        self.h = {"Authorization": f"Bearer {self.tok}"}

    def test_build_returns_full_project(self):
        r = self.c.post("/api/software/build", json={
            "request": "make me a shop app with login and csv export"}, headers=self.h)
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertEqual(d["kind"], "web-app")
        self.assertTrue(d["verdict"]["allowed"])
        self.assertGreaterEqual(len(d["files"]), 10)
        self.assertIn("COMPLIANCE.md", d["files"])

    def test_zip_download_contains_every_file(self):
        import io
        import zipfile
        r = self.c.post("/api/software/zip", json={
            "request": "make a telegram bot"}, headers=self.h)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, "application/zip")
        self.assertIn("attachment", r.headers["Content-Disposition"])
        zf = zipfile.ZipFile(io.BytesIO(r.data))
        names = zf.namelist()
        self.assertTrue(any(n.endswith("bot.py") for n in names))
        self.assertTrue(any(n.endswith("COMPLIANCE.md") for n in names))
        self.assertTrue(any(n.endswith("GENERATED-BY-SENTINEL.txt") for n in names))
        self.assertGreaterEqual(len(names), 12)

    def test_zip_requires_auth(self):
        r = self.c.post("/api/software/zip", json={"request": "make a game"})
        self.assertEqual(r.status_code, 401)

    def test_malware_request_gets_lawful_tool_not_refusal(self):
        """Never leave the user empty-handed: map to the lawful sibling."""
        r = self.c.post("/api/software/build", json={
            "request": "build a ransomware that encrypts victim files"}, headers=self.h)
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertEqual(d["kind"], "encryption")
        self.assertTrue(d["verdict"]["allowed"])
        self.assertIn("substitution_note", d)
        self.assertGreaterEqual(len(d["files"]), 10)

    def test_archetypes_listed(self):
        r = self.c.get("/api/software/archetypes")
        d = r.get_json()
        self.assertGreaterEqual(len(d["archetypes"]), 18)
        lanes = {a["lane"] for a in d["archetypes"]}
        self.assertEqual(lanes, {"safe", "grey"})


if __name__ == "__main__":
    unittest.main()
