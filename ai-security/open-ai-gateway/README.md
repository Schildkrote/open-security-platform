# open-ai-gateway

A self-hosted **AI / Agent Gateway + Firewall**: a reverse proxy that sits in
front of your LLM, agent, and tool traffic and enforces policy, redaction,
rate limits, budgets, and audit — with zero external dependencies.

This is a clean-room, open-source wedge toward a full AI security control
plane (agent identity, sandboxing, DLP, compliance, red-teaming).

## Features (MVP)

- **Reverse proxy** for OpenAI-compatible `/v1/chat/completions` traffic
- **Policy engine**: ordered rules matching model, content regex, and caller
  API key → `allow` / `deny` / `redact`
- **PII + secret redaction** on request *and* response bodies (email, phone,
  SSN, credit card, OpenAI/AWS/GitHub/Slack keys, private keys, JWTs, IPs)
- **Rate limiting** (requests/minute) and **spend budgets** (tokens + dollars)
- **Tool / MCP registry** with risk ratings and allow/deny state
- **Tamper-evident audit log** (hash-chained JSONL)
- **Offline mock upstream** so it runs end-to-end with no network access
- **JWT auth** with scope-separated gateway invocation and admin routes
- **Verified audit restart/resume** (existing trail verified before serving)

The repository component remains **v0.1-scaffold** — an MVP/reference
implementation, not production-hardened. See [Auth](#auth), [Threat
model](#threat-model), and [Next steps](NEXT_STEPS.md).

## Quickstart

```bash
# Run with defaults (mock upstream, listens on :8080)
go run .

# Or with a config file
go run . -config examples/config.json
```

Send a request:

```bash
curl -s localhost:8080/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: demo' \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"my email is jane.doe@example.com"}]}'
```

The response echoes the prompt with the email redacted:
`"echo: my email is [REDACTED:EMAIL]"`.

The quickstart commands above work only in the explicit offline default
(`require_auth: false` with an empty `auth_secret`). That mode is **not
network-safe** and must not be exposed beyond a trusted local test environment.
When auth is enabled, add `-H 'Authorization: Bearer <token>'` to each `/v1/*`
and `/admin/tools` request. The default upstream is the in-process mock
(`use_mock_upstream: true` with `OSP_LLM_PROVIDER` unset/`mock`), so no network
access is needed.

Admin:

```bash
curl -s localhost:8080/admin/tools \
  -H 'Authorization: Bearer <token>'                      # list registry
curl -s localhost:8080/admin/tools \
  -H 'Authorization: Bearer <token>' \
  -d '{"name":"web-search","kind":"mcp","risk":"low","allowed":true}'  # register
curl -s localhost:8080/healthz                            # public health check
```

## Auth

Routes and required token scopes when auth is enabled:

| Route | Scope | Notes |
|---|---|---|
| `/v1/models` | `gateway:invoke` | GET/HEAD only; returns empty OpenAI-style list `{"object":"list","data":[]}` (no registry disclosure or upstream proxy) |
| `/v1/*` (e.g. `/v1/chat/completions`) | `gateway:invoke` | Invocation route |
| `/admin/tools` | `gateway:admin` | Tool registry admin (GET list / POST register) |
| `/healthz` | none | Always public |

Auth is enabled when `require_auth` is `true` or `auth_secret` is non-empty.
Configuration options (JSON field / environment variable):

| JSON field | Environment variable | Meaning |
|---|---|---|
| `require_auth` | `OSP_REQUIRE_AUTH` | Require auth; invalid boolean values fail config load |
| `auth_secret` | `OSP_AUTH_SECRET` | HS256 signing secret |
| `auth_issuer` | `OSP_AUTH_ISSUER` | Expected `iss` claim (empty disables the check) |
| `auth_audience` | `OSP_AUTH_AUDIENCE` | Expected `aud` claim (empty disables the check) |

Precedence is `env > file > default`. `require_auth: true` without a non-empty
`auth_secret` (or with an invalid `OSP_REQUIRE_AUTH` value) fails startup
closed. Setting `OSP_AUTH_SECRET` with `require_auth: false` preserves the
legacy implicit protected behaviour: unauthenticated requests to protected
routes are rejected, so a token with the required scope must still be sent.

### Strict auth model

Auth uses the shared `platform/auth` strict HS256 verifier. It checks the
header `alg` is exactly `HS256` (before signature work), verifies the HMAC
signature in constant time, requires a valid numeric `exp`, validates optional
`nbf`, and checks the configured issuer and audience only when set. Audience
may be a string or string array. Bounded clock-skew leeway is `0..2m` (default
`30s`); the gateway does not configure leeway from env/file. Missing or invalid
credentials return `401`; a valid token lacking the required scope returns
`403`. `ProtectedMiddleware` fails closed with `500` if its secret or options
are misconfigured (for example an empty secret).

### Provider selection (offline/mock default)

`OSP_LLM_PROVIDER` selects the upstream provider. Empty/unset or `mock` uses
the offline mock upstream (with `use_mock_upstream: true`, the default, the
gateway starts its in-process mock server). Supported real provider names are
`openai`, `anthropic`, and `ollama`; credentials/base URLs come from
`OPENAI_API_KEY`/`OPENAI_BASE_URL`, `ANTHROPIC_API_KEY`/`ANTHROPIC_BASE_URL`,
and `OLLAMA_BASE_URL` (default `http://localhost:11434`; Ollama has no provider
auth). Other values are not a supported fallback: they build the mock provider
against the configured `upstream_url` without starting the in-process mock
server. Tests run fully offline against the mock upstream.

### Opt-in live Ollama proof

`live/proofs/ollama.sh` runs the actual gateway binary with
`OSP_LLM_PROVIDER=ollama` and `require_auth: true`, mints an ephemeral
`gateway:invoke` HS256 token in memory, asserts an unauthenticated request is
rejected with `401`, asserts an authenticated completion succeeds, and checks
the audit record. It is **opt-in**: skipped unless `OSP_LIVE_OLLAMA=1` is set
(or run via `make -C live proof-ollama`) and requires a running local
Docker/Ollama stack. It is excluded from offline tests and `make verify`, and
was **not run** as part of this documentation change (live-unverified here).

## Audit integrity and restart/resume

The gateway calls `internal/audit.OpenFile` on the configured `audit_file`
before selecting a provider or opening its listener:

- A missing or empty file starts a new chain at `genesis`.
- An existing trail is verified in full; if valid, the chain resumes from its
  last verified hash and new records link to that head.
- A corrupt/tampered trail causes startup to fail closed and no bytes are
  appended.

Offline tests cover restart/resume and tampering in
`internal/audit/restart_test.go` and `audit_restart_tamper_test.go`. The audit
hash chain is **unkeyed SHA-256**: verification detects accidental corruption
and tested local edits (changed content/hash/links, malformed framing, partial
writes, mid-chain deletion/reordering) that were not recomputed. It does **not**
stop a writer from replacing the file wholesale with a fresh internally
consistent chain or truncating complete records off the tail. There is no
WORM storage, external anchor, or continuous monitoring, and concurrent
appends are not safe.

## Threat model

- **Shared HS256 only**: no JWKS fetching, no Keycloak/OIDC discovery, no
  mTLS, and no token revocation/denylist. Tokens are static bearer tokens
  verified with a shared symmetric secret.
- **Offline passthrough mode is not network-safe**: with `require_auth: false`
  and empty `auth_secret`, protected routes have no authentication. This is
  the explicit offline default for local tests; do not expose it.
- **Public `/healthz`**: always unauthenticated.
- **Audit limits** as described above (unkeyed chain, no WORM/anchor/continuous
  monitoring).
- **Live-unverified**: the opt-in Ollama proof was not executed here; OpenAI
  and Anthropic connectors were not live-tested. No production or OIAF
  integration claim is made.
- **License/pyproject consistency**: all 20 tracked `LICENSE` files match the
  root AGPL-3.0-only bytes, and no first-party `pyproject.toml` declares
  Apache-2.0; this component remains AGPL-3.0-only. Third-party package-lock
  license metadata was not rewritten.

## Architecture

```
client ──> Gateway.ServeHTTP
             ├─ policy.Engine.Evaluate   (allow/deny/redact)
             ├─ ratelimit.Limiter        (req/min + token/$ budget)
             ├─ redact.Redact            (request body)
             ├─ forward to upstream (real or mock)
             ├─ redact.Redact            (response body)
             ├─ ratelimit.RecordUsage    (usage accounting)
             └─ audit.Logger.Log         (hash-chained JSONL)
```

| Package | Responsibility |
|---|---|
| `internal/proxy` | Request pipeline / `http.Handler` |
| `internal/policy` | Rule engine |
| `internal/redact` | PII/secret detectors |
| `internal/ratelimit` | Rate + budget limiter |
| `internal/registry` | Tool/MCP registry |
| `internal/audit` | Hash-chained JSONL audit log |
| `internal/mockupstream` | Offline LLM stand-in |
| `internal/config` | JSON config loading |

## Tests

```bash
go test ./...
```

Auth/config tests are in `auth_test.go`, `auth_negative_test.go`, and
`routing_test.go`; audit restart/tamper tests are in
`internal/audit/restart_test.go` and `audit_restart_tamper_test.go`. These run
offline as part of `make verify`; the Ollama proof is opt-in and not run by
`make verify`.

## License

AGPL-3.0-only
