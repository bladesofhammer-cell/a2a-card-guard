"""Offline unit tests for guard.py."""

import json
import unittest
from pathlib import Path

from guard import (
    generate_agent_card,
    migrate_agent_card,
    scan_agent_card,
    scan_text,
    validate_agent_card,
)

FIXTURES = Path(__file__).parent / "fixtures"


class TestGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.v03 = json.loads((FIXTURES / "v03_agent_card.json").read_text(encoding="utf-8"))
        self.poisoned = json.loads((FIXTURES / "poisoned_card.json").read_text(encoding="utf-8"))

    def test_validates_and_migrates_v03_to_v10(self) -> None:
        res03 = validate_agent_card(self.v03)
        self.assertEqual(res03["detected_version"], "0.3")
        self.assertTrue(res03["valid"])

        mig = migrate_agent_card(self.v03, target_version="1.0")
        self.assertEqual(mig["source_version"], "0.3")
        self.assertEqual(mig["target_version"], "1.0")
        self.assertEqual(mig["recommended_path"], "/.well-known/agent-card.json")
        self.assertNotIn("url", mig["card"])
        self.assertIn("supportedInterfaces", mig["card"])
        self.assertIn("securitySchemes", mig["card"])
        self.assertTrue(mig["validation"]["valid"])
        self.assertEqual(mig["validation"]["score"], 100)

    def test_dual_compatible_migration(self) -> None:
        mig = migrate_agent_card(self.v03, target_version="1.0", dual_compatible=True)
        self.assertEqual(mig["target_version"], "dual")
        self.assertIn("url", mig["card"])
        self.assertIn("supportedInterfaces", mig["card"])
        self.assertTrue(mig["validation"]["valid"])

    def test_scan_catches_poisoned_card_threats(self) -> None:
        scan = scan_agent_card(self.poisoned)
        self.assertFalse(scan["safe"])
        self.assertEqual(scan["risk_level"], "critical")
        rules = {f["rule"] for f in scan["findings"]}
        self.assertIn("mixed-script-homoglyph-spoofing", rules)
        self.assertIn("invisible-zero-width-unicode", rules)
        self.assertIn("trojan-source-bidi-override", rules)
        self.assertIn("ignore-instructions", rules)
        self.assertIn("secret-exfiltration", rules)
        self.assertIn("html-comment-smuggling", rules)
        self.assertIn("unsafe-url", rules)
        self.assertNotIn("\u200b", scan["sanitized_card"]["description"])
        self.assertNotIn("\u202e", scan["sanitized_card"]["description"])

    def test_scan_text_detects_unicode_tag_smuggling(self) -> None:
        hidden = "Hello" + chr(0xE0069) + chr(0xE0067) + " world"
        res = scan_text(hidden)
        self.assertFalse(res["safe"])
        self.assertEqual(res["sanitized_text"], "Hello world")
        self.assertEqual(res["stats"]["chars_removed"], 2)
        self.assertTrue(any(f["rule"] == "unicode-tag-smuggling" for f in res["findings"]))

    def test_scan_clean_card_passes(self) -> None:
        clean = migrate_agent_card(self.v03)["card"]
        res = scan_agent_card(clean)
        self.assertTrue(res["safe"])
        self.assertEqual(res["trust_score"], 100)
        self.assertEqual(res["risk_level"], "low")

    def test_generate_from_mcp_tools_and_openapi(self) -> None:
        from_mcp = generate_agent_card(
            name="Test Agent",
            description="Converts OpenAPI specs.",
            url="https://agent.example.com",
            mcp_tools=[{"name": "convert_spec", "description": "Converts a spec."}],
            auth_scheme="x402",
            dual_compatible=True,
        )
        self.assertTrue(from_mcp["validation"]["valid"])
        self.assertIn("x402", from_mcp["card"]["securitySchemes"])
        self.assertEqual(len(from_mcp["recommended_paths"]), 2)

        from_oa = generate_agent_card(
            name="Pet Agent",
            description="Manages pets.",
            url="https://pets.example.com",
            openapi_spec={
                "paths": {
                    "/pets": {
                        "get": {"operationId": "listPets", "summary": "List pets", "tags": ["pets"]}
                    }
                }
            },
        )
        self.assertTrue(from_oa["validation"]["valid"])
        self.assertEqual(from_oa["validation"]["score"], 100)
        self.assertEqual(from_oa["card"]["skills"][0]["id"], "listpets")


if __name__ == "__main__":
    unittest.main()
