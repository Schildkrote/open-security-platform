# AI Security

Runtime security for LLMs, agents, RAG, and MCP.

All components in this portfolio remain **v0.1-scaffold**: self-contained MVPs
with mock/in-memory defaults and offline tests. None is production-ready, and
no OIAF integration is claimed for these components. Both gateways have real
local auth and audit paths with verified offline tests, but their threat model
is deliberately limited (see [Threat model](#threat-model)).

| Component | Lang | Description |
|---|---|---|
| `ai-security/open-ai-gateway` | Go | LLM/agent gateway + firewall: reverse proxy with policy engine, PII/secret redaction, rate limits & budgets, tool/MCP registry, and hash-chained audit. |
| `ai-security/ai-access-broker` | Node/TS | Employee AI access broker: SSO, app catalog, approval workflows, DLP/redaction proxy, data-residency controls, and usage/spend tracking. |
| `ai-security/mcp-security-gateway` | Node/TS | MCP security gateway: JSON-RPC proxy with tool registry, allowlists, policy, secret injection, egress filtering, and tool-poisoning detection. |
| `ai-security/rag-authorization` | Python | RAG authorization engine: document-level ACL retrieval filtering, sensitivity labels, automatic classification, and overexposure detection. |
| `ai-security/agent-sandbox` | Python | Agent runtime sandbox: confined filesystem/network/shell, resource limits, session recording, and snapshot/rollback. |

## Capability status (what is implemented and tested offline)

### `open-ai-gateway`

- **Offline/mock default**: `use_mock_upstream: true` and no
  `OSP_LLM_PROVIDER` (or `mock`) uses the in-process mock upstream.
  `OSP_LLM_PROVIDER` accepts the real providers `openai`, `anthropic`, and
  `ollama`; unsupported values are not a supported fallback (they build the
  mock provider against the configured `upstream_url` without starting the
  in-process mock server). The default unauthenticated config
  (`require_auth: false` with empty `auth_secret`) is an **offline passthrough
  mode and is not network-safe**.
- **Gateway auth**: enabled when `require_auth`/`OSP_REQUIRE_AUTH` is true or
  `auth_secret`/`OSP_AUTH_SECRET` is non-empty. Protected routes:
  - `/v1/models` and `/v1/*` require scope **`gateway:invoke`**
  - `/admin/tools` requires scope **`gateway:admin`**
  - `/healthz` stays **public**

  `auth_issuer`/`OSP_AUTH_ISSUER` and `auth_audience`/`OSP_AUTH_AUDIENCE` are
  optional and checked only when configured (surrounding whitespace is
  trimmed). Precedence is `env > file > default`. `auth_secret` /
  `OSP_AUTH_SECRET` is used verbatim: leading/trailing whitespace (including a
  whitespace-only value) is rejected at startup even when `require_auth` is
  false, while internal whitespace is preserved; `require_auth: true` with an
  empty secret and an invalid `OSP_REQUIRE_AUTH` value also fail startup
  closed. Configuration errors do not echo the configured secret. Tokens must
  carry a numeric `exp`; optional `nbf` is enforced when present, and optional
  `iat` is accepted only as a positive numeric date (malformed, zero, or
  negative `iat` is rejected). Setting `OSP_AUTH_SECRET` while
  `require_auth: false` still enables auth (legacy implicit behavior); the
  explicit auth-disabled mode remains open and is for trusted local tests only.
  `/v1/models` returns an empty OpenAI-style list
  (`{"object":"list","data":[]}`, GET/HEAD only) and does not disclose the tool
  registry or proxy upstream models. Auth tests live in
  `ai-security/open-ai-gateway/auth_test.go`, `auth_negative_test.go`, and
  `routing_test.go`.
- **Audit verified restart/resume**: `internal/audit.OpenFile` verifies an
  existing `audit_file` before the gateway serves or opens its listener. A
  missing/empty file starts a new chain at `genesis`; a valid existing trail is
  fully verified and resumed from its last verified hash, and new records link
  to that head. A corrupt or tampered trail refuses startup and appends no
  bytes. Verified offline by
  `ai-security/open-ai-gateway/internal/audit/restart_test.go` and
  `ai-security/open-ai-gateway/audit_restart_tamper_test.go`.
- **Opt-in Ollama proof**: the real Ollama connector is selected with
  `OSP_LLM_PROVIDER=ollama` and `OLLAMA_BASE_URL` (default
  `http://localhost:11434`; no provider auth). `live/proofs/ollama.sh` proves
  the actual gateway path against a local Ollama stack, but it is skipped
  unless `OSP_LIVE_OLLAMA=1` is set (or `make -C live proof-ollama` is run) and
  requires Docker/Ollama. It is excluded from offline tests / `make verify` and
  was **not run** for this documentation change; treat the live proof as
  unverified here.

### `mcp-security-gateway`

- **Offline/mock default**: with `MCP_TRANSPORT` unset the executor is the
  offline mock, and `DB_PATH` defaults to in-memory SQLite. With `REQUIRE_AUTH`
  unset/empty and no auth variables set, `/mcp` keeps the legacy
  offline-compatibility behavior (an unverified bearer value is used as a
  principal label). That mode is **not network-safe** for untrusted callers.
- **Caller auth**: set `REQUIRE_AUTH=1` (exact value) and `AUTH_SECRET` (at
  least 32 UTF-8 bytes). `AUTH_ISSUER` and `AUTH_AUDIENCE` are optional.
  Setting any auth variable without `REQUIRE_AUTH=1`, an unsupported
  `REQUIRE_AUTH` value, or a missing/short secret fails startup closed; those
  errors do not echo `AUTH_SECRET`. Current claims are `sub` (required, audited
  as the principal), `exp` (required, numeric), optional `nbf`, optional `iss`,
  optional `aud` (string or array), and required scope **`mcp:invoke`**
  supplied via a space-delimited `scope` string or an array in `scp` or
  `scopes`. The `Authorization` bearer scheme is matched case-insensitively.
  Tokens use shared HS256 only; verification happens before the request body is
  read. Missing or invalid tokens return 401, insufficient scope returns 403,
  and failures are audited without logging the token.
- **Admin auth**: `ADMIN_TOKEN` is a separate raw bearer token required on all
  `/admin/*` routes (caller JWTs are not accepted there). `HOST` defaults to
  `127.0.0.1`; if `ADMIN_TOKEN` is unset and `HOST` is not loopback, startup
  is refused. If `ADMIN_TOKEN` is unset on loopback, `/admin/*` is unprotected
  and can register `stdio:` servers that spawn local processes — do not expose
  that mode. `/healthz` is **public**.
- **Audit verification**: the SQLite `audit_log` is an unkeyed SHA-256 hash
  chain verified by `GET /admin/audit/verify` (`src/audit.ts`). The unkeyed
  limits below apply; there is no claim of startup-time verification or WORM
  storage here.
- Offline tests are in `ai-security/mcp-security-gateway/test/auth.test.ts`
  (verifier, startup fail-closed, HTTP caller auth, admin token, public health,
  and offline compatibility). Real third-party MCP server interop and live
  transports remain unverified; stdio/HTTP tests use local fakes.

## Threat model

These limits apply to the implemented auth and audit paths in both gateways:

- **Auth is shared HS256 only.** There is no JWKS fetching, no Keycloak/OIDC
  discovery, no mTLS, and no token revocation/denylist. Credentials are static
  bearer tokens verified with a shared symmetric secret; token issuance,
  rotation, and key management are operator responsibilities.
- **Audit integrity is unkeyed SHA-256.** The chain detects accidental
  corruption and tested local modifications (changed content/hash/links,
  malformed framing, partial writes, and mid-chain deletion/reordering) when
  verified. It does **not** prevent a party able to write the file/database
  from replacing it wholesale with a freshly computed, internally consistent
  chain or truncating complete records off the tail. There is no WORM storage,
  no external anchoring of the head, and no continuous monitoring; gateway
  verification is startup/resume and MCP verification is on request, not a
  background control. Concurrent appends are not safe.
- **`/healthz` is public** in both gateways and returns a liveness response
  without auth.
- **Unauthenticated network modes are unsafe.** Gateway auth-disabled
  passthrough mode, MCP offline-compatibility mode, and unauthenticated MCP
  admin on loopback when `ADMIN_TOKEN` is unset are for trusted local
  development only.
- **No production or OIAF integration claim.** These components are not
  production-hardened and are not integrated with OIAF in this slice.

## Live-unverified items and remaining follow-up

- The opt-in Ollama proof exists in the repo but was **not run** for this
  change; it needs Docker/Ollama and `OSP_LIVE_OLLAMA=1`. The OpenAI and
  Anthropic connectors are code paths without a live proof here.
- MCP real third-party server interop, stdio sandboxing/isolation, child
  supervision, and HTTP session/resumability features remain unverified/future
  work; see the component `NEXT_STEPS.md` files for the honest gap lists.
- **First-party license alignment is complete.** The root `LICENSE` is the
  canonical AGPL-3.0-only text; every component `LICENSE` matches it, and all
  Python `pyproject.toml` license declarations, Node `package.json` manifests,
  and workspace entries in `package-lock.json` declare `AGPL-3.0-only`. No
  first-party component `LICENSE` or `pyproject.toml` license mismatch remains.
  Third-party dependency license metadata in `package-lock.json` (for example
  the root `@biomejs/biome` devDependency and its platform binaries, listed as
  `MIT OR Apache-2.0`) describes those upstream packages, is not first-party
  component metadata, and is intentionally left untouched.

See each component's `README.md` and `NEXT_STEPS.md` in the repository.
