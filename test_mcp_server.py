"""Offline unit tests for the zero-dep stdio MCP server."""

import json
import unittest
from pathlib import Path

from mcp_server import handle_message

FIXTURES = Path(__file__).parent / "fixtures"


class TestMCPServer(unittest.TestCase):
    def test_mcp_lifecycle_and_scan(self) -> None:
        poisoned = json.loads((FIXTURES / "poisoned_card.json").read_text(encoding="utf-8"))

        init = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "a2a-card-guard")
        self.assertIsNone(handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        listed = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(listed["result"]["tools"]), 5)

        call = handle_message({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "scan_agent_card", "arguments": {"card": poisoned}},
        })
        self.assertFalse(call["result"]["isError"])
        data = json.loads(call["result"]["content"][0]["text"])
        self.assertFalse(data["safe"])
        self.assertGreaterEqual(data["stats"]["high_severity_count"], 3)


if __name__ == "__main__":
    unittest.main()
