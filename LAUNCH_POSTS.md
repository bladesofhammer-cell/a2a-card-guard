# Launch Post Drafts — A2A Card Guard

> Drafts only — post manually if/when you want traffic.

## 1. Hacker News (`Show HN`)
**Title:** `Show HN: A2A Card Guard – Validator, Poisoning Scanner, and v0.3→v1.0 Migrator for Agent Cards`

**Body:**
Two things kept biting anyone implementing the A2A protocol:
1. Schema drift between `v0.3` (`/.well-known/agent.json`) and `v1.0` (`/.well-known/agent-card.json` with `supportedInterfaces`).
2. **Agent Card poisoning** — invisible zero-width Unicode, Unicode tag smuggling, Trojan Source bidi overrides, homoglyph spoofing, and prompt-injection payloads tucked inside `description`/`examples`.

Built a tiny deterministic firewall (pure-stdlib core + zero-dep stdio MCP server + FastAPI):
- Validates `v0.3` & `v1.0` Agent Cards (`0–100` score)
- Scans & sanitizes cards and raw messages for Unicode/bidi/homoglyph/injection payloads
- Migrates `v0.3` → `v1.0` (with optional dual-compatible output)
- Generates A2A cards straight from MCP tool lists or OpenAPI specs

Zero LLM calls, zero server-side URL fetching (no SSRF), and dogfoods both `/.well-known/agent-card.json` and `/.well-known/agent.json`.

GitHub: `https://github.com/bladesofhammer-cell/a2a-card-guard`
API Docs: `https://a2a-card-guard.onrender.com/docs`
