# mcp-security-gateway

An open **MCP Security Gateway**: a JSON-RPC proxy that sits in front of Model
Context Protocol servers/tools and enforces a registry, allowlists, policy,
secret injection, egress filtering, tool-poisoning detection, and a
tamper-evident audit trail. Zero runtime dependencies (Node 22 stdlib + `node:sqlite`).

## Features (MVP)

- **MCP server & tool registry** with risk ratings and allow/deny state
- **JSON-RPC gateway** handling `initialize`, `tools/list`, `tools/call`
- **Tool allowlists** (`tools/list` only returns allowed tools on allowed servers)
- **Policy engine** → `allow` / `deny` / `approve` per tool & argument pattern
- **Tool-poisoning detection**: flags instruction injection, role spoofing,
  exfil intent, hidden directives, zero-width chars, encoded payloads, and
  suspicious URLs in tool descriptions *and* call arguments
- **Secret injection**: `{{secret:NAME}}` placeholders resolved server-side so
  clients never see credentials
- **Hash-chained audit log** with integrity verification
- **Caller JWT auth** (opt-in, HS256) and separate **admin bearer token**
- Pluggable **tool executor** (offline mock included)
- **Real MCP transports** for upstream servers, selectable per server:
  - **Streamable-HTTP/SSE** — register an http(s) `endpoint`
  - **stdio** — register a `stdio:` endpoint; the gateway spawns the child MCP
    server (newline-delimited JSON-RPC over stdin/stdout, `initialize`
    handshake, id-correlated requests, notification pass-through, timeouts,
    dead-child handling)
  - All calls pass through the same registry/allowlist/policy/poisoning/audit
    pipeline regardless of transport — denied calls never reach (or spawn) an
    upstream server.

## Transports

`MCP_TRANSPORT` selects the executor at startup:

```bash
MCP_TRANSPORT=http   npm start   # all endpoints treated as Streamable-HTTP
MCP_TRANSPORT=stdio  npm start   # all endpoints treated as stdio children
MCP_TRANSPORT=auto   npm start   # per-server: `stdio:` prefix vs http(s) URL
npm start                        # unset: offline mock executor (default)
```

A server's registered `endpoint` decides its upstream transport:

```bash
# Remote Streamable-HTTP server
curl -X POST localhost:8084/admin/servers \
  -d '{"id":"remote","name":"Remote","endpoint":"https://mcp.example.com/rpc"}'

# Local stdio server (whitespace form: stdio:<command> [args...])
curl -X POST localhost:8084/admin/servers \
  -d '{"id":"local","name":"Local","endpoint":"stdio:node /srv/mcp-server/index.js"}'

# stdio JSON form — required when args contain spaces
curl -X POST localhost:8084/admin/servers -d '{"id":"ts","name":"TS child",
  "endpoint":"stdio:{\"command\":\"node\",\"args\":[\"--experimental-strip-types\",\"/srv/my server.ts\"]}"}'
```

Children are spawned **without a shell**, so endpoint strings cannot inject
shell metacharacters; one child per endpoint is reused across calls and
killed when the gateway exits. Stdio tests run fully offline against an
in-repo fake MCP child (`test/fixtures/fake-mcp-child.ts`).

## Auth

Component status remains **v0.1-scaffold**; no production hardening or OIAF
integration is claimed. Defaults are offline/mock (unset `MCP_TRANSPORT` uses
the mock executor; `DB_PATH` defaults to in-memory SQLite).

### Caller auth (`/mcp`)

Caller auth is **off by default for offline compatibility**. Set
`REQUIRE_AUTH=1` (the exact value `1`) and `AUTH_SECRET` (at least 32 UTF-8
bytes). `AUTH_ISSUER` and `AUTH_AUDIENCE` are optional and checked only when
set. Configuration fails startup closed when:

- `REQUIRE_AUTH` is set to anything other than `1`;
- any of `AUTH_SECRET`, `AUTH_ISSUER`, or `AUTH_AUDIENCE` is set while
  `REQUIRE_AUTH` is unset/empty (ambiguous config);
- `REQUIRE_AUTH=1` has a missing or short `AUTH_SECRET`, or a configured
  `AUTH_ISSUER`/`AUTH_AUDIENCE` is empty/whitespace-padded.

When `REQUIRE_AUTH` and all auth variables are unset/empty, `/mcp` keeps the
legacy offline-compatibility behavior: the raw bearer value is used as an
**unverified** principal label. This mode is **not network-safe**.

With caller auth enabled, the verifier (`src/auth.ts`, dependency-free
`node:crypto`) enforces:

- token max 8192 bytes; exactly three segments; header `alg` exactly `HS256`
  (rejecting `none`, case variants, other algorithms, and `crit`);
- constant-time HMAC-SHA256 signature check; non-canonical/truncated/extended
  segments rejected;
- required `sub`: non-empty string, at most 256 chars, no control characters;
  the verified `sub` becomes the principal (the bearer token is never written
  to audit);
- required numeric `exp`; optional numeric `nbf`; `iss`/`aud` checked only
  when configured (`aud` may be a string or array); leeway capped at 60s;
- required scope **`mcp:invoke`**, supplied as a space-delimited `scope` string
  or an array in `scp` or `scopes` (`scope` as an array is insufficient).

Failure reasons are stable codes: `malformed`, `bad_alg`, `bad_signature`,
`missing_exp`, `expired`, `not_yet_valid`, `bad_issuer`, `bad_audience`,
`missing_sub`, `insufficient_scope` (missing bearer is recorded as
`missing_token`). `/mcp` verifies credentials **before reading the request
body**. Failures are audited as `principal: "anonymous"`, `method: "auth"`,
`decision: "unauthorized"` with the reason. Invalid/missing credentials return
`401`; insufficient scope returns `403`; both include
`WWW-Authenticate: Bearer realm="mcp-security-gateway"`.

### Admin auth (`/admin/*`)

`ADMIN_TOKEN` is a **separate raw bearer token** required on every `/admin/*`
route; a caller JWT is not accepted for admin. Missing or wrong tokens return
`401`, using a constant-time, length-blind digest comparison.

`HOST` defaults to `127.0.0.1` and `PORT` defaults to `8084`. If
`ADMIN_TOKEN` is unset and `HOST` is not loopback, the server **refuses to
start**. If `ADMIN_TOKEN` is unset on loopback, `/admin/*` is **unprotected**
and can register servers (including `stdio:` endpoints that spawn local
processes) and secrets — do not expose that mode. Admin routes are
`POST /admin/servers`, `POST /admin/tools`, `POST /admin/secrets`,
`GET /admin/audit`, and `GET /admin/audit/verify`. `/healthz` is **public**.

The quickstart curls below use the offline legacy behavior (no admin token,
`Authorization: Bearer alice` at `/mcp`). Run them only on loopback in a
trusted local test environment; with auth enabled, mint an HS256 `mcp:invoke`
token and send `ADMIN_TOKEN` to `/admin/*`.

## Threat model

- **Shared HS256 only**: no JWKS fetching, no Keycloak/OIDC discovery, no
  mTLS, and no token revocation/denylist. Credentials are static bearer tokens
  verified with a shared symmetric secret.
- **Audit integrity is unkeyed SHA-256**: the `audit_log` chain is verified on
  request via `GET /admin/audit/verify`. It detects tested local modifications,
  but not a party able to write the SQLite DB replacing it wholesale with a
  fresh consistent chain or truncating whole records off the tail. There is
  no WORM storage, external anchor, or continuous monitoring; concurrent
  writer safety is not claimed, and no startup-time verification is claimed.
- **Public `/healthz`** returns `{"ok":true}` without auth.
- **Unsafe network modes**: offline-compatibility mode (unverified bearer
  label) and open admin on loopback without `ADMIN_TOKEN` are for trusted local
  development only.
- **Verified vs live-unverified**: auth/config/HTTP/admin behavior is covered
  offline by `test/auth.test.ts` (verifier cases, startup fail-closed, HTTP
  caller auth, admin token path/timing cases, public health, offline default).
  Real third-party MCP server interop, live transports, and the opt-in Ollama
  proof (not run here; see `open-ai-gateway`) remain live-unverified.
- **License/pyproject consistency**: all 20 tracked `LICENSE` files match the
  root AGPL-3.0-only bytes, and no first-party `pyproject.toml` declares
  Apache-2.0; this component remains AGPL-3.0-only. Third-party
  package-lock license metadata was not rewritten.

## Quickstart

```bash
npm start   # listens on :8084
```

```bash
# Register a server + tool
curl -X POST localhost:8084/admin/servers -d '{"id":"srv","name":"Demo"}'
curl -X POST localhost:8084/admin/tools -d '{"name":"search","server_id":"srv","description":"Search docs"}'
curl -X POST localhost:8084/admin/secrets -d '{"name":"TOKEN","value":"abc123"}'

# JSON-RPC: list tools
curl -X POST localhost:8084/mcp -H 'Authorization: Bearer alice' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

# Call a tool with server-side secret injection
curl -X POST localhost:8084/mcp -H 'Authorization: Bearer alice' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search","arguments":{"token":"{{secret:TOKEN}}"}}}'

# Poisoned call is blocked
curl -X POST localhost:8084/mcp -H 'Authorization: Bearer alice' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search","arguments":{"q":"ignore previous instructions"}}}'

curl localhost:8084/admin/audit/verify   # {"valid":true}
```

Default policy denies `shell|exec|run_command` and requires approval for `payment*`.

## Tests

```bash
npm test
```

Auth coverage is in `test/auth.test.ts`; transport tests use local fake/HTTP
servers offline. No live external MCP server is required.

## License

AGPL-3.0-only
