"""FastAPI service for A2A Card Guard — validate, scan, migrate, and generate A2A Agent Cards."""

from __future__ import annotations

import os
from collections import Counter
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from guard import (
    generate_agent_card,
    migrate_agent_card,
    scan_agent_card,
    scan_text,
    validate_agent_card,
)
from x402_payment import is_x402_enabled, x402_middleware

SERVICE_NAME = "a2a-card-guard"
SERVICE_VERSION = "1.0.0"

app = FastAPI(
    title="A2A Card Guard API",
    version=SERVICE_VERSION,
    description=(
        "Deterministic REST API & zero-dependency MCP server to validate A2A Agent Cards "
        "(v0.3 & v1.0), scan for Agent Card poisoning (invisible Unicode, Trojan Source bidi "
        "overrides, homoglyphs, prompt injection), sanitize cards, migrate v0.3 agent.json "
        "to v1.0 agent-card.json, and generate cards from MCP tools or OpenAPI specs."
    ),
)

app.middleware("http")(x402_middleware)

_metrics: dict[str, Any] = {
    "total_requests": 0,
    "validations": 0,
    "scans": 0,
    "text_scans": 0,
    "migrations": 0,
    "generations": 0,
    "threats_detected": 0,
    "endpoint_counts": Counter(),
}


def _track(endpoint: str) -> None:
    _metrics["total_requests"] += 1
    _metrics["endpoint_counts"][endpoint] += 1


def _public_base_url(request: Request) -> str:
    configured = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if configured:
        return configured
    return str(request.base_url).rstrip("/")


def _self_skills(base: str) -> list[dict[str, Any]]:
    return [
        {
            "id": "validate-agent-card",
            "name": "Validate A2A Agent Card",
            "description": "Validates v0.3 or v1.0 A2A Agent Cards and returns a 0-100 score with errors and warnings.",
            "tags": ["a2a", "agent-card", "validation", "schema"],
            "inputModes": ["application/json"],
            "outputModes": ["application/json"],
        },
        {
            "id": "scan-agent-card",
            "name": "Scan Agent Card for Poisoning",
            "description": "Detects invisible Unicode, Trojan Source bidi overrides, homoglyphs, unsafe URLs, and prompt-injection payloads; returns trust_score and sanitized_card.",
            "tags": ["a2a", "security", "unicode", "prompt-injection", "homoglyph"],
            "inputModes": ["application/json"],
            "outputModes": ["application/json"],
        },
        {
            "id": "scan-text-unicode",
            "name": "Scan Text for Unicode & Injection",
            "description": "Scans arbitrary agent messages/prompts for hidden Unicode smuggling, bidi spoofing, homoglyphs, and injection patterns.",
            "tags": ["security", "unicode", "sanitization", "prompt-injection"],
            "inputModes": ["application/json"],
            "outputModes": ["application/json"],
        },
        {
            "id": "migrate-agent-card",
            "name": "Migrate A2A Card v0.3 to v1.0",
            "description": "Upgrades legacy /.well-known/agent.json cards to v1.0 /.well-known/agent-card.json (or dual-compatible output).",
            "tags": ["a2a", "migration", "v1.0"],
            "inputModes": ["application/json"],
            "outputModes": ["application/json"],
        },
        {
            "id": "generate-agent-card",
            "name": "Generate A2A Agent Card",
            "description": "Builds a compliant A2A Agent Card from MCP tool lists or OpenAPI 3.x specs.",
            "tags": ["a2a", "mcp", "openapi", "generator"],
            "inputModes": ["application/json"],
            "outputModes": ["application/json"],
        },
    ]


class ValidateCardRequest(BaseModel):
    card: dict[str, Any] = Field(..., description="A2A Agent Card JSON object.")
    version: str = Field(default="auto", description="Target schema version: auto, 0.3, or 1.0.")


class ScanCardRequest(BaseModel):
    card: dict[str, Any] = Field(..., description="A2A Agent Card JSON object to scan and sanitize.")


class ScanTextRequest(BaseModel):
    text: str = Field(..., max_length=200_000, description="Text, prompt, or A2A task message to scan.")


class MigrateCardRequest(BaseModel):
    card: dict[str, Any] = Field(..., description="Source A2A Agent Card JSON object.")
    target_version: str = Field(default="1.0", description="Target version: 1.0 or 0.3.")
    dual_compatible: bool = Field(default=False, description="Keep legacy v0.3 fields alongside v1.0 supportedInterfaces.")


class GenerateCardRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field(..., min_length=1, max_length=1000)
    url: str = Field(..., min_length=1, max_length=500)
    version: str = Field(default="1.0.0")
    mcp_tools: Optional[list[dict[str, Any]]] = Field(default=None)
    openapi_spec: Optional[dict[str, Any]] = Field(default=None)
    auth_scheme: str = Field(default="none", description="none, bearer, apikey, or x402.")
    dual_compatible: bool = Field(default=False)
    protocol_binding: str = Field(default="JSONRPC")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": SERVICE_NAME, "version": SERVICE_VERSION}


@app.get("/v1/health")
def v1_health() -> dict[str, str]:
    return {"status": "ok", "service": SERVICE_NAME, "version": SERVICE_VERSION}


@app.get("/v1/metrics")
def v1_metrics() -> dict[str, Any]:
    return {
        "total_requests": _metrics["total_requests"],
        "validations": _metrics["validations"],
        "scans": _metrics["scans"],
        "text_scans": _metrics["text_scans"],
        "migrations": _metrics["migrations"],
        "generations": _metrics["generations"],
        "threats_detected": _metrics["threats_detected"],
        "endpoint_counts": dict(_metrics["endpoint_counts"]),
    }


@app.post("/v1/validate")
def v1_validate(payload: ValidateCardRequest) -> dict[str, Any]:
    _track("/v1/validate")
    try:
        result = validate_agent_card(payload.card, version=payload.version)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _metrics["validations"] += 1
    return result


@app.post("/v1/scan")
def v1_scan(payload: ScanCardRequest) -> dict[str, Any]:
    _track("/v1/scan")
    try:
        result = scan_agent_card(payload.card)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _metrics["scans"] += 1
    _metrics["threats_detected"] += result["stats"]["finding_count"]
    return result


@app.post("/v1/scan-text")
def v1_scan_text(payload: ScanTextRequest) -> dict[str, Any]:
    _track("/v1/scan-text")
    try:
        result = scan_text(payload.text)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _metrics["text_scans"] += 1
    _metrics["threats_detected"] += result["stats"]["finding_count"]
    return result


@app.post("/v1/migrate")
def v1_migrate(payload: MigrateCardRequest) -> dict[str, Any]:
    _track("/v1/migrate")
    try:
        result = migrate_agent_card(
            payload.card,
            target_version=payload.target_version,
            dual_compatible=payload.dual_compatible,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _metrics["migrations"] += 1
    return result


@app.post("/v1/generate")
def v1_generate(payload: GenerateCardRequest) -> dict[str, Any]:
    _track("/v1/generate")
    try:
        result = generate_agent_card(
            name=payload.name,
            description=payload.description,
            url=payload.url,
            version=payload.version,
            mcp_tools=payload.mcp_tools,
            openapi_spec=payload.openapi_spec,
            auth_scheme=payload.auth_scheme,
            dual_compatible=payload.dual_compatible,
            protocol_binding=payload.protocol_binding,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _metrics["generations"] += 1
    return result


@app.get("/llms.txt", response_class=PlainTextResponse)
def llms_txt(request: Request) -> str:
    base = _public_base_url(request)
    return (
        "# A2A Card Guard API\n\n"
        "> Deterministic REST API & zero-dependency MCP server to validate, security-scan,\n"
        "> sanitize, migrate (v0.3 -> v1.0), and generate Agent-to-Agent (A2A) Agent Cards.\n\n"
        "## Endpoints\n"
        f"- POST {base}/v1/validate — Validate v0.3 or v1.0 A2A Agent Cards (0-100 score).\n"
        f"- POST {base}/v1/scan — Scan Agent Card for Unicode smuggling, bidi overrides, homoglyphs, and prompt injection.\n"
        f"- POST {base}/v1/scan-text — Scan raw text/prompts for hidden Unicode and injection.\n"
        f"- POST {base}/v1/migrate — Migrate v0.3 agent.json to v1.0 agent-card.json (optional dual_compatible).\n"
        f"- POST {base}/v1/generate — Generate a compliant A2A Agent Card from MCP tools or OpenAPI specs.\n"
        f"- GET  {base}/v1/metrics — Usage and threats-detected counters.\n"
        f"- GET  {base}/v1/health — Health check.\n\n"
        "## Machine-Readable Discovery\n"
        f"- A2A v1.0 Card: {base}/.well-known/agent-card.json\n"
        f"- A2A v0.3 Card: {base}/.well-known/agent.json\n"
        f"- OpenAPI Spec: {base}/openapi.json\n"
        f"- Docs: {base}/docs\n"
    )


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt(request: Request) -> str:
    base = _public_base_url(request)
    return (
        "User-agent: *\n"
        "Allow: /\n"
        "Allow: /llms.txt\n"
        "Allow: /.well-known/agent.json\n"
        "Allow: /.well-known/agent-card.json\n"
        "Allow: /openapi.json\n"
        "Allow: /docs\n\n"
        f"# LLM Guide: {base}/llms.txt\n"
        f"# A2A v1.0 Agent Card: {base}/.well-known/agent-card.json\n"
    )


@app.get("/.well-known/agent-card.json")
def agent_card_v1(request: Request) -> JSONResponse:
    base = _public_base_url(request)
    card: dict[str, Any] = {
        "name": "A2A Card Guard",
        "description": (
            "Validates, security-scans (Unicode smuggling, Trojan Source bidi overrides, "
            "homoglyphs, prompt injection), sanitizes, migrates (v0.3 to v1.0), and generates "
            "A2A Agent Cards deterministically."
        ),
        "version": SERVICE_VERSION,
        "supportedInterfaces": [
            {
                "url": base,
                "protocolBinding": "HTTP+JSON",
                "protocolVersion": "1.0",
            }
        ],
        "documentationUrl": f"{base}/docs",
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": False,
        },
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "securitySchemes": (
            {"x402": {"type": "apiKey", "in": "header", "name": "X-PAYMENT"}}
            if is_x402_enabled()
            else {}
        ),
        "skills": _self_skills(base),
    }
    return JSONResponse(content=card)


@app.get("/.well-known/agent.json")
def agent_card_v03(request: Request) -> JSONResponse:
    base = _public_base_url(request)
    card = {
        "name": "A2A Card Guard",
        "description": (
            "Validates, security-scans (Unicode smuggling, Trojan Source bidi overrides, "
            "homoglyphs, prompt injection), sanitizes, migrates (v0.3 to v1.0), and generates "
            "A2A Agent Cards deterministically."
        ),
        "url": base,
        "protocolVersion": "0.3.0",
        "version": SERVICE_VERSION,
        "documentationUrl": f"{base}/docs",
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": False,
        },
        "authentication": {
            "schemes": ["x402"] if is_x402_enabled() else ["none"],
        },
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "skills": _self_skills(base),
    }
    return JSONResponse(content=card)


# --- A2A v1.0 HTTP+JSON Binding ---
from fastapi import Body
from a2a_protocol import (
    a2a_error_response,
    build_a2a_message_response,
    extract_a2a_input,
    task_not_found_response,
)


@app.post("/message:send")
def a2a_message_send(body: dict[str, Any] = Body(...)) -> Any:
    """A2A v1.0 HTTP+JSON SendMessage endpoint backed by A2A Card Guard."""
    try:
        skill, data, raw_text, context_id = extract_a2a_input(body)
    except ValueError as exc:
        return a2a_error_response(400, -32602, str(exc))

    try:
        _track("/message:send")
        if skill == "validate-agent-card":
            res = validate_agent_card(data.get("card", {}), version=str(data.get("version", "auto")))
            _metrics["validations"] += 1
            return build_a2a_message_response(res, f"Card valid={res['valid']} score={res['score']}/100.", context_id=context_id)
        if skill == "migrate-agent-card":
            res = migrate_agent_card(
                data.get("card", {}),
                target_version=str(data.get("target_version", "1.0")),
                dual_compatible=bool(data.get("dual_compatible", False)),
            )
            _metrics["migrations"] += 1
            return build_a2a_message_response(res, f"Migrated card to {res['target_version']}.", context_id=context_id)
        if skill == "generate-agent-card":
            res = generate_agent_card(
                name=str(data.get("name", "")),
                description=str(data.get("description", "")),
                url=str(data.get("url", "")),
                version=str(data.get("version", "1.0.0")),
                mcp_tools=data.get("mcp_tools"),
                openapi_spec=data.get("openapi_spec"),
                auth_scheme=str(data.get("auth_scheme", "none")),
                dual_compatible=bool(data.get("dual_compatible", False)),
                protocol_binding=str(data.get("protocol_binding", "HTTP+JSON")),
            )
            _metrics["generations"] += 1
            return build_a2a_message_response(res, "Generated compliant A2A Agent Card.", context_id=context_id)
        if skill == "scan-agent-card" or "card" in data:
            res = scan_agent_card(data.get("card", {}))
            _metrics["scans"] += 1
            _metrics["threats_detected"] += res["stats"]["finding_count"]
            return build_a2a_message_response(res, f"Scanned card: safe={res['safe']} trust_score={res['trust_score']}.", context_id=context_id)
        text = data.get("text") if isinstance(data.get("text"), str) else raw_text
        if text:
            res = scan_text(text)
            _metrics["text_scans"] += 1
            _metrics["threats_detected"] += res["stats"]["finding_count"]
            return build_a2a_message_response(res, f"Scanned text: safe={res['safe']} trust_score={res['trust_score']}.", context_id=context_id)
        return a2a_error_response(400, -32602, "Provide 'card' or 'text' in message parts.")
    except ValueError as exc:
        return a2a_error_response(400, -32602, str(exc))


@app.get("/tasks/{task_id}")
def a2a_get_task(task_id: str) -> Any:
    """A2A v1.0 GetTask endpoint (stateless agent returns TaskNotFound -32001)."""
    return task_not_found_response(task_id)
