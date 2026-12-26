"""Zero-dependency pure-stdlib stdio MCP server for A2A Card Guard.

Speaks JSON-RPC 2.0 over stdin/stdout so Claude Desktop, Cursor, Antigravity,
Glama, and other MCP clients can validate, scan, migrate, and generate A2A
Agent Cards with zero external dependencies and zero LLM calls.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Optional

from guard import (
    generate_agent_card,
    migrate_agent_card,
    scan_agent_card,
    scan_text,
    validate_agent_card,
)

SERVER_NAME = "a2a-card-guard"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "validate_agent_card",
        "description": "Validate an A2A Agent Card (v0.3 agent.json or v1.0 agent-card.json) and return a 0-100 compatibility score with exact errors and warnings.",
        "inputSchema": {
            "type": "object",
            "required": ["card"],
            "properties": {
                "card": {"type": "object", "description": "A2A Agent Card JSON object."},
                "version": {"type": "string", "enum": ["auto", "0.3", "1.0"], "default": "auto"},
            },
        },
    },
    {
        "name": "scan_agent_card",
        "description": "Scan an A2A Agent Card for poisoning: invisible zero-width Unicode, Unicode tag smuggling, Trojan Source bidi overrides, homoglyph spoofing, unsafe URLs, and prompt injection. Returns trust_score and sanitized_card.",
        "inputSchema": {
            "type": "object",
            "required": ["card"],
            "properties": {
                "card": {"type": "object", "description": "A2A Agent Card JSON object to scan and sanitize."},
            },
        },
    },
    {
        "name": "scan_text_unicode",
        "description": "Scan arbitrary text, prompts, or A2A task messages for invisible Unicode smuggling, bidi overrides, homoglyphs, and prompt-injection patterns; returns trust_score and sanitized_text.",
        "inputSchema": {
            "type": "object",
            "required": ["text"],
            "properties": {
                "text": {"type": "string", "description": "Text content to inspect and sanitize."},
            },
        },
    },
    {
        "name": "migrate_agent_card",
        "description": "Migrate a legacy A2A v0.3 agent.json card to v1.0 agent-card.json (with optional dual_compatible mode preserving v0.3 fields).",
        "inputSchema": {
            "type": "object",
            "required": ["card"],
            "properties": {
                "card": {"type": "object", "description": "Source A2A Agent Card JSON object."},
                "target_version": {"type": "string", "enum": ["1.0", "0.3"], "default": "1.0"},
                "dual_compatible": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "generate_agent_card",
        "description": "Generate a compliant A2A Agent Card from MCP tool definitions or an OpenAPI 3.x specification.",
        "inputSchema": {
            "type": "object",
            "required": ["name", "description", "url"],
            "properties": {
                "name": {"type": "string"},
                "description": {"type": "string"},
                "url": {"type": "string"},
                "version": {"type": "string", "default": "1.0.0"},
                "mcp_tools": {"type": "array", "items": {"type": "object"}},
                "openapi_spec": {"type": "object"},
                "auth_scheme": {"type": "string", "enum": ["none", "bearer", "apikey", "x402"], "default": "none"},
                "dual_compatible": {"type": "boolean", "default": False},
            },
        },
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "validate_agent_card":
        return validate_agent_card(args.get("card"), version=str(args.get("version", "auto")))
    if name == "scan_agent_card":
        return scan_agent_card(args.get("card"))
    if name == "scan_text_unicode":
        return scan_text(args.get("text"))
    if name == "migrate_agent_card":
        return migrate_agent_card(
            args.get("card"),
            target_version=str(args.get("target_version", "1.0")),
            dual_compatible=bool(args.get("dual_compatible", False)),
        )
    if name == "generate_agent_card":
        return generate_agent_card(
            name=str(args.get("name", "")),
            description=str(args.get("description", "")),
            url=str(args.get("url", "")),
            version=str(args.get("version", "1.0.0")),
            mcp_tools=args.get("mcp_tools"),
            openapi_spec=args.get("openapi_spec"),
            auth_scheme=str(args.get("auth_scheme", "none")),
            dual_compatible=bool(args.get("dual_compatible", False)),
        )
    raise ValueError(f"Unknown tool: {name}")


def handle_message(msg: dict[str, Any]) -> Optional[dict[str, Any]]:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if msg_id is None:
        return None

    try:
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            args = params.get("arguments") or {}
            try:
                data = _call_tool(tool_name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32603, "message": str(exc)},
        }


def main() -> None:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
