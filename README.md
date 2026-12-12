## License

Copyright 2026 Roberta Barba. Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

## Author

**Roberta Barba**
Cybersecurity Analyst · PhD candidate, West University of Timișoara (UVT)
Research: Virtual Reality and Serious Games for Inclusion and Accessibility

GitHub: [@geo787](https://github.com/geo787)
LinkedIn: [Roberta Barba](LINK-ul-TĂU-DE-LINKEDIN)

# MCP Security Gateway

Lightweight, low-latency security proxy for **Model Context Protocol (MCP) tool calls**. It sits between an
AI agent and its tools, and decides `ALLOW` / `BLOCK` for every call (and every tool *result*) in real time.

```
 agent ──tools/call──▶ ┌────────────────────────────── gateway ──────────────────────────────┐ ──▶ MCP server
                       │ L0 session lock check                                               │
                       │ L1 policy_engine   schema · RBAC · injection · secrets · paths · SSRF│
                       │ L2 anomaly_engine  sliding-window transition + attack-chain scoring │
                       │ L3 circuit_breaker cumulative decayed risk → lock session           │
                       │    audit_logger    hash-chained JSON audit trail                    │
                       └─────────────────────────────────────────────────────────────────────┘
```

## Layout

```
mcp_gateway/
  config.py          Settings (GATEWAY_* env vars)
  models.py          Pydantic v2 request / decision / audit schemas
  policy_engine.py   Layer 1 – deterministic rules
  anomaly_engine.py  Layer 2 – behavioral sequence detector
  circuit_breaker.py Layer 3 – per-session breaker
  audit_logger.py    Layer 3 – explainable, tamper-evident audit log
  pipeline.py        Orchestrates the layers
  main.py            FastAPI app factory
tests/               Attack-scenario suite (pytest + pytest-asyncio)
```

## Quickstart

```bash
pip install -r requirements-dev.txt && pytest -q          # 32 scenarios

docker compose up --build                                   # gateway on :8080
curl -s localhost:8080/v1/tool-calls/evaluate -H 'content-type: application/json' -d '{
  "session_id":"demo","role":"viewer","tool_name":"read_file","arguments":{"path":"/etc/shadow"}}' | jq
```

| Endpoint | Purpose |
|---|---|
| `POST /v1/tool-calls/evaluate` | Verdict for a proposed tool call |
| `POST /v1/tool-results/inspect` | Scan tool output for indirect prompt injection before the LLM sees it |
| `GET /v1/sessions/{id}` · `POST /v1/sessions/{id}/reset` | Operator view / override (`X-Admin-Token`) |
| `GET /healthz` | Liveness |

Integration pattern: wrap your MCP client's `call_tool` — POST the call to `/evaluate`, execute only on `ALLOW`,
then POST the output to `/inspect` before returning it to the model.

## How decisions are made

* **Risk is 0–100.** `call_risk = tool base risk + Σ(rule scores) + anomaly score`, capped at 100.
* **BLOCK** if any *hard* rule fires **or** `call_risk ≥ GATEWAY_BLOCK_THRESHOLD` (70).
* **Circuit breaker:** every call adds its risk to a session total that decays (half-life 300 s). At
  `GATEWAY_BREAKER_THRESHOLD` (100) the session locks (auto-expiry 900 s, or operator reset).
* **Behavioral layer:** transition weights, attack chains matched as *subsequences* (decoy calls don't evade), and
  window entropy. Only allowed calls enter a session's window.

## Audit / EU AI Act alignment

Each decision is one JSON line: `session_id`, `tool_name`, `risk_score`, `triggered_rules` (id, layer, score,
human-readable detail), `decision`, `latency_ms`, plus `request_id`, `role`, `arguments_sha256` and a SHA-256
hash chain (`prev_hash`/`record_hash`). Raw arguments are never logged. This supports record-keeping (Art. 12),
human oversight via lock/reset (Art. 14) and cybersecurity controls (Art. 15); it is a technical building block,
not a compliance guarantee.

## Known limitations (PoC)

* `role` is taken from the request body — bind it to an authenticated identity (JWT/mTLS) in production.
* State is in-memory and per-process; use Redis (or sticky routing) for multi-replica deployments.
* Path checks are lexical; the executor must still enforce real-path/symlink containment.
* Regex heuristics miss homoglyph/semantic injections; treat Layer 1 as a floor, not a ceiling. Rule sets and
  weights (`policy_engine.py`, `DEFAULT_TRANSITIONS`/`DEFAULT_PATTERNS`) are meant to be tuned on real traffic.
* Strict by design: a workspace-read → encode → external-send flow scores high even to an allowlisted host.
