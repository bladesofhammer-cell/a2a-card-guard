# A2A Card Guard

Security firewall, schema validator, `v0.3 → v1.0` migrator, and generator for **Agent-to-Agent (A2A) Agent Cards** (`/.well-known/agent.json` & `/.well-known/agent-card.json`).

- **\$0 runtime cost:** Zero LLM calls, zero database, zero upstream network requests (no SSRF risk).
- **Pure Python stdlib core & MCP server:** Instant installation with zero third-party dependencies.
- **Catches real A2A poisoning:** Invisible zero-width Unicode, Unicode tag smuggling (`U+E0000–U+E007F`), Trojan Source bidi overrides, mixed-script Cyrillic/Greek homoglyph spoofing, HTML comment smuggling, unsafe URL schemes, and prompt-injection patterns.
- **Dual discovery:** Serves **both** `/.well-known/agent.json` (`v0.3`) and `/.well-known/agent-card.json` (`v1.0`) plus `/llms.txt` and `/robots.txt`.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/validate` | Validate `v0.3` or `v1.0` Agent Cards (`0–100` score) |
| `POST` | `/v1/scan` | Scan Agent Card for poisoning & return `trust_score` + `sanitized_card` |
| `POST` | `/v1/scan-text` | Scan arbitrary text/prompts for hidden Unicode & injection |
| `POST` | `/v1/migrate` | Migrate `v0.3` `agent.json` → `v1.0` `agent-card.json` (optional `dual_compatible`) |
| `POST` | `/v1/generate` | Generate compliant A2A Agent Cards from MCP tools or OpenAPI specs |
| `GET` | `/v1/metrics` | Request & threats-detected counters |
| `GET` | `/.well-known/agent-card.json` | A2A v1.0 Agent Card |
| `GET` | `/.well-known/agent.json` | A2A v0.3 Agent Card |

## Use as a Local MCP Server (stdio, zero dependencies)

```json
{
  "mcpServers": {
    "a2a-card-guard": {
      "command": "python",
      "args": ["mcp_server.py"]
    }
  }
}
```

Tools exposed: `validate_agent_card`, `scan_agent_card`, `scan_text_unicode`, `migrate_agent_card`, `generate_agent_card`.

## Run Tests

```bash
python -m unittest discover -s . -v
```

---

## Discovery & Ecosystem Links

- **Unified Hub (19 deterministic tools):** https://bladesofhammer-cell.github.io/
- **Hosted API Docs:** https://a2a-card-guard.onrender.com/docs
- **Glama MCP Server:** https://glama.ai/mcp/servers/bladesofhammer-cell/a2a-card-guard
- **RapidAPI (Free 100/mo):** https://rapidapi.com/bladesofhammercell/api/a2a-card-guard
- **A2A v1.0 Agent Card:** https://a2a-card-guard.onrender.com/.well-known/agent-card.json
- **a2acards.com Listing Request:** https://github.com/stliu/a2acards/issues/171
- **Agent Trust Pulse (6h uptime & trust scores):** https://bladesofhammer-cell.github.io/benchmark/

---

## A2A v1.0 Protocol Endpoints (`HTTP+JSON`)

- `GET /.well-known/agent-card.json` — A2A v1.0 Agent Card
- `GET /.well-known/agent.json` — Legacy A2A v0.3 Agent Card
- `POST /message:send` — Stateless A2A `SendMessage` dispatcher backed by the deterministic `/v1/*` handlers
- `GET /tasks/{id}` — Returns A2A `TaskNotFoundError` (`-32001`, HTTP `404`) because this agent is stateless
