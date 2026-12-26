"""Offline tests for dual A2A discovery cards and x402 gating."""

import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from api import app
from guard import validate_agent_card


class TestDiscoveryAndX402(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_self_cards_pass_own_validator_and_stay_public_under_x402(self) -> None:
        with patch.dict(os.environ, {"X402_ENABLED": "true", "X402_TEST_TOKEN": "tok123"}):
            v1_resp = self.client.get("/.well-known/agent-card.json")
            self.assertEqual(v1_resp.status_code, 200)
            v1_check = validate_agent_card(v1_resp.json(), version="1.0")
            self.assertTrue(v1_check["valid"], msg=str(v1_check["errors"]))

            v03_resp = self.client.get("/.well-known/agent.json")
            self.assertEqual(v03_resp.status_code, 200)
            v03_check = validate_agent_card(v03_resp.json(), version="0.3")
            self.assertTrue(v03_check["valid"], msg=str(v03_check["errors"]))

            self.assertEqual(self.client.get("/llms.txt").status_code, 200)
            self.assertEqual(self.client.get("/robots.txt").status_code, 200)

            blocked = self.client.post("/v1/scan-text", json={"text": "hi"})
            self.assertEqual(blocked.status_code, 402)

            allowed = self.client.post(
                "/v1/scan-text",
                json={"text": "hi"},
                headers={"X-PAYMENT": "tok123"},
            )
            self.assertEqual(allowed.status_code, 200)


if __name__ == "__main__":
    unittest.main()
