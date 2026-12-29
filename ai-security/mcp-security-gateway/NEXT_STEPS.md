# Next Steps — mcp-security-gateway

## Done — real MCP transports (with evidence)

- **Streamable-HTTP/SSE transport** (`src/transport.ts`, `HttpTransport`) —
  proxies `tools/call` JSON-RPC to remote MCP servers, parses both plain JSON
  and `text/event-stream` responses. Verified by `test/transport.test.ts`
  against a local throwaway HTTP server (offline).
- **Stdio transport** (`src/stdio.ts`, `StdioTransport`) — proxies JSON-RPC 2.0
  to a **real child MCP server process** (`node:child_process` spawn, no
  shell) using MCP stdio framing: newline-delimited JSON over the child's
  stdin/stdout. Implements the MCP lifecycle (`initialize` +
  `notifications/initialized`), request/response correlation by id,
  notification pass-through (`onNotification`), per-request timeouts,
  dead-child handling, and auto-`method not found` replies to server→client
  requests (e.g. sampling). Verified by `test/stdio.test.ts` against an
  in-repo fake MCP child (`test/fixtures/fake-mcp-child.ts`) — offline, no
  network, no external server.
- **Per-upstream transport selection** — a server's registered `endpoint`
  decides its transport: `stdio:<command> [args...]` (whitespace form) or
  `stdio:{"command":…,"args":[…]}` (JSON form, for args containing spaces) →
  stdio child; an http(s) URL → Streamable-HTTP. `MCP_TRANSPORT=http|stdio|auto`
  selects the executor (`auto` = per-endpoint `CompositeTransport`); unset keeps
  the offline mock. Documented in the README and `src/server.ts`.
- **No security bypass** — stdio traffic runs through the same
  `Gateway.toolsCall` pipeline as HTTP: registry → server/tool allowlist →
  policy engine → poisoning scan → secret injection → hash-chained audit. The
  transport is the executor *at the end* of that chain; `test/stdio.test.ts`
  asserts denied/poisoned/disallowed calls never spawn a child at all.

### What is still mocked / honest gaps

- The stdio tests use an **in-repo fake child** (`test/fixtures/fake-mcp-child.ts`),
  not a real third-party MCP server package (zero-runtime-deps and offline-test
  rules). Framing/lifecycle match the spec, but no interop run against a real
  published server has been done yet.
- Stdio children are spawned with the gateway's environment; there is **no
  per-tenant isolation** (no sandboxing, no cgroup/namespace, no dropped
  privileges) yet — pair with `agent-sandbox` for untrusted servers.
- **No child pool/restart policy**: one child per endpoint, lazily spawned,
  killed on transport close; crashed sessions are replaced on next call but
  there is no supervisor, backoff, or health probing.
- **No stdio-side `tools/list` discovery**: the registry remains the source of
  truth (tools are registered via `/admin/tools`); the child's `tools/list` is
  not yet crawled/merged or re-scanned for rug-pulls.
- HTTP transport has no session management (`Mcp-Session-Id`), resumability, or
  GET-stream listening — single-shot POST + optional SSE body only.

## Done — caller and admin auth (with evidence)

- **Caller auth on `/mcp`** (`src/auth.ts`, `src/server.ts`) — opt-in via
  `REQUIRE_AUTH=1` plus `AUTH_SECRET` (at least 32 UTF-8 bytes); optional
  `AUTH_ISSUER`/`AUTH_AUDIENCE`. Invalid or ambiguous auth configuration
  (unsupported `REQUIRE_AUTH`, auth vars without `REQUIRE_AUTH=1`, missing/short
  secret) fails startup closed. The dependency-free HS256 verifier enforces
  exact `alg=HS256`, constant-time HMAC, required `sub` (verified principal,
  never the raw token in audit), required numeric `exp`, optional `nbf`,
  configured `iss`/`aud`, bounded leeway (≤60s), token size/encoding limits,
  and required scope **`mcp:invoke`** (space-delimited `scope` string or an
  array in `scp` or `scopes`). `/mcp` verifies auth before reading the body;
  failures are audited (`anonymous`/`auth`/`unauthorized` + reason) and return
  401 or 403 with
  `WWW-Authenticate: Bearer realm="mcp-security-gateway"`.
- **Admin auth** — `ADMIN_TOKEN` is a raw bearer token required on every
  `/admin/*` route (JWTs ignored), compared in constant time without leaking
  length; missing/wrong returns 401. `HOST` defaults to `127.0.0.1`. If
  `ADMIN_TOKEN` is unset and `HOST` is non-loopback, startup is refused; if
  unset on loopback, `/admin/*` is unprotected (and can register `stdio:`
  servers/secrets) — documented as unsafe beyond local development.
  `/healthz` remains public.
- **Offline compatibility preserved** — with `REQUIRE_AUTH` and all auth vars
  unset/empty, `/mcp` keeps legacy behavior (unverified bearer string as
  principal label). This mode is not network-safe.
- **Evidence** — `test/auth.test.ts`: valid scoped token/`scp` array,
  missing/wrong scope, required/enforced `exp`, `nbf`, leeway bounds,
  issuer/audience only when configured, alg/signature/malformed/subject
  attacks, constant-time comparison; startup fail-closed matrix and valid
  startup; HTTP success audits `sub` not token, missing/malformed/wrong-scope/
  expired/nbf/alg/signature refused, `/healthz` open, admin token required and
  JWTs ignored, same-prefix/longer/shorter admin tokens refused, offline
  default keeps legacy `/mcp`.

### Threat model limits

- **Shared HS256 only** — no JWKS fetching, no Keycloak/OIDC discovery, no
  mTLS, no revocation/denylist; static bearer handling with a shared symmetric
  secret.
- **Audit chain is unkeyed SHA-256** (`src/audit.ts`) verified on request via
  `GET /admin/audit/verify`: detects local modifications to rows/links but not
  wholesale DB/file replacement with a freshly computed consistent chain or
  whole-record tail truncation. No WORM storage, external anchor, or continuous
  monitoring; concurrent writer safety is not claimed.
- **Unauthenticated modes are unsafe**: offline-compat `/mcp` and loopback
  `/admin/*` without `ADMIN_TOKEN` are trusted-local-development only.
- **Live-unverified**: real third-party MCP server interoperability and live
  transports remain unproven; the opt-in Ollama proof for `open-ai-gateway`
  was not run here.
- **License/pyproject consistency**: all 20 tracked `LICENSE` files match the
  root AGPL-3.0-only bytes and no first-party `pyproject.toml` retains
  Apache-2.0. Third-party package-lock license metadata was not rewritten.

## Real MCP transport (remaining)
- **Egress enforcement** to server endpoints via a controlled network path.
- Crawl child/remote `tools/list` into the registry with poisoning re-scan on
  change (rug-pull detection hook).

## Detection depth
- Replace heuristics with **classifiers** for prompt-injection and poisoning.
- **Static + dynamic analysis of tools/plugins** before registration
  (pair with `agent-sandbox` to detonate tool code safely).
- Detect **rug-pull** attacks (tool behavior changing after approval).

## Authorization & identity
- Landed baseline: shared-secret HS256 caller JWT with `sub`, required
  `mcp:invoke` scope, and separate `ADMIN_TOKEN` for admin routes (see Done
  above). Remaining:
- **Full OIDC / JWKS / mTLS / revocation** instead of a single shared HS256
  secret and static bearer tokens.
- **Per-principal tool ACLs** and just-in-time approval workflows (today scope
  is gateway-wide `mcp:invoke`, not per-tool).
- **OAuth on-behalf-of** / `agent-identity` integration so tools act with a
  scoped user/agent identity.

## Governance & observability
- OpenTelemetry traces of every tool call; cost/latency metrics.
- **Session recording/replay** of tool invocations for audit.
- Emit evidence to `ai-compliance-hub`.

## Platform
- Multi-tenant policy, Postgres backend, HA, admin UI.
- Signed tool manifests / reputation registry for a tool marketplace.
