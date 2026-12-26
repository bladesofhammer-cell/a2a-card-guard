"""Offline API tests for api.py."""

import json
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from api import app

FIXTURES = Path(__file__).parent / "fixtures"


class TestAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)
        self.v03 = json.loads((FIXTURES / "v03_agent_card.json").read_text(encoding="utf-8"))
        self.poisoned = json.loads((FIXTURES / "poisoned_card.json").read_text(encoding="utf-8"))

    def test_health_and_metrics(self) -> None:
        self.assertEqual(self.client.get("/health").status_code, 200)
        self.assertEqual(self.client.get("/v1/health").status_code, 200)
        self.assertEqual(self.client.get("/v1/metrics").status_code, 200)

    def test_validate_scan_migrate_generate(self) -> None:
        val = self.client.post("/v1/validate", json={"card": self.v03})
        self.assertEqual(val.status_code, 200)
        self.assertTrue(val.json()["valid"])

        scan = self.client.post("/v1/scan", json={"card": self.poisoned})
        self.assertEqual(scan.status_code, 200)
        self.assertFalse(scan.json()["safe"])

        tscan = self.client.post("/v1/scan-text", json={"text": "safe\u200btext"})
        self.assertEqual(tscan.status_code, 200)
        self.assertEqual(tscan.json()["sanitized_text"], "safetext")

        mig = self.client.post("/v1/migrate", json={"card": self.v03, "target_version": "1.0"})
        self.assertEqual(mig.status_code, 200)
        self.assertEqual(mig.json()["validation"]["score"], 100)

        gen = self.client.post(
            "/v1/generate",
            json={
                "name": "Demo",
                "description": "Demo agent.",
                "url": "https://demo.example.com",
                "mcp_tools": [{"name": "ping", "description": "Returns pong."}],
            },
        )
        self.assertEqual(gen.status_code, 200)
        self.assertTrue(gen.json()["validation"]["valid"])

        m = self.client.get("/v1/metrics").json()
        self.assertGreaterEqual(m["threats_detected"], 1)


if __name__ == "__main__":
    unittest.main()
