# Next Steps — open-ai-gateway

The MVP is a working, dependency-free gateway. To grow it into a production
AI security control plane:

## Done — verified offline (with evidence)

- **Gateway auth (shared HS256 JWT)** — strict verifier via `platform/auth`
  checks `alg` is exactly `HS256`, HMAC signature, required numeric `exp`,
  optional `nbf`, and configured `iss`/`aud`; missing/invalid credentials are
  `401`, missing scope is `403`, and `/healthz` stays public.
  `/v1/models` and `/v1/*` require scope `gateway:invoke`; `/admin/tools`
  requires `gateway:admin`. Config supports `require_auth`/`OSP_REQUIRE_AUTH`,
  `auth_secret`/`OSP_AUTH_SECRET`, `auth_issuer`/`OSP_AUTH_ISSUER`, and
  `auth_audience`/`OSP_AUTH_AUDIENCE` with `env > file > default` precedence;
  `require_auth: true` without a secret or an invalid boolean fails startup
  closed. Setting `OSP_AUTH_SECRET` with `require_auth: false` preserves the
  legacy implicit protection. Verified by `auth_test.go`
  (`TestProtectedRoutesRejectMissingAndMalformedCredentials`,
  `TestProtectedRoutesRejectInvalidTokens`,
  `TestProtectedRoutesEnforceScopes`,
  `TestProtectedRoutesAcceptValidScopedTokens`,
  `TestProtectedRoutesPreventBypass`,
  `TestHealthzIsPublicInProtectedMode`,
  `TestIssuerAndAudienceValidation`,
  `TestMuxFailsClosedOnMisconfiguredAuth`,
  `TestStartupFailsClosedOnInvalidAuthConfiguration`,
  `TestConfigDefaultsAndFileLoading`,
  `TestConfigEnvironmentOverrides`,
  `TestConfigRejectsInvalidAuthConfiguration`,
  `TestLegacySecretEnvEnablesAuth`, `TestExplicitOfflineMode`),
  `auth_negative_test.go` (bad-credential matrix, wrong-scope 403, public
  health, startup fail-closed, explicit offline behavior, exact path variants),
  and `routing_test.go` (`/v1/models` empty list/no registry disclosure,
  method handling, inference routing, admin auth).
- **Audit verified restart/resume** — `internal/audit.OpenFile` runs before any
  provider/listener starts. A missing/empty trail starts at `genesis`; an
  existing trail is fully verified and resumed from its last verified hash; a
  corrupt trail refuses startup and writes no bytes. Verified by
  `internal/audit/restart_test.go`
  (`TestMissingFileStartsAtGenesis`,
  `TestAppendCloseReopenAppendVerify`,
  `TestStartupRejectsCorruptAuditWithoutWriting`) and
  `audit_restart_tamper_test.go`
  (`TestGatewayAuditRestartResumeFullChain`,
  `TestGatewayAuditDetectsTamperingAndRefusesReopen`,
  `TestGatewayStartupRefusesCorruptAuditFile`). The chain is **unkeyed
  SHA-256**: it detects tested local edits/deletion/reordering/framing
  changes, not wholesale file replacement or whole-record truncation by a
  writer, and there is no WORM/external anchor/continuous monitoring.
- **Opt-in Ollama proof path** — `live/proofs/ollama.sh` runs the real gateway
  binary against Ollama with `OSP_LLM_PROVIDER=ollama`, `require_auth: true`,
  and an ephemeral HS256 token, asserting 401 without auth, an authenticated
  completion, and its audit record. It is skipped unless `OSP_LIVE_OLLAMA=1`
  (or `make -C live proof-ollama`) and requires Docker/Ollama. It is excluded
  from offline CI/`make verify` and was **not run** as part of this change.

## Core hardening
- **Streaming (SSE) support**: currently buffers full responses; add
  chunk-by-chunk redaction for `stream: true`.
- **Real upstream auth**: forward/rotate provider API keys from a secrets
  store instead of trusting client-supplied keys.
- **Persistent stores**: replace in-memory limiter/registry with SQLite/Postgres
  so state survives restarts and scales across replicas.
- **Distributed rate limiting**: Redis-backed counters for multi-instance deploys.
- **Full OIDC / mTLS / revocation**: current auth is shared-secret HS256 only
  with static bearer handling — add JWKS/Keycloak discovery, mTLS, and token
  revocation/rotation instead of a single shared secret.

## Detection quality
- Swap regex redaction for **NER models** (Presidio, GLiNER) for higher recall.
  > **Blocking prerequisite: fix fail-open first.** `redactor.Presidio.Redact`
  > returns the input unchanged on ANY error — a downed service, a non-2xx
  > response, a decode failure — so PII transits upstream while the audit trail
  > records no redactions. That is not a false record, but it means the gateway's
  > core function can be silently off. The `Redactor` interface
  > (`Redact(text) (string, []string)`) has no error channel, so "backend
  > unreachable" is indistinguishable from "nothing sensitive". Wiring Presidio in
  > therefore requires an interface change across every implementation, and the new
  > backend must fail CLOSED like the response-shape guards do. This is latent
  > rather than live today: the shipped binary only constructs `Regex{}`, which has
  > no failure mode, and no config knob selects a backend. The moment one does,
  > this becomes blocker-class for a PII-removal product.
- Add **prompt-injection / jailbreak classifiers** to the policy engine.
- **DLP dictionaries** and custom sensitive-data patterns per tenant.

## Platform expansion (the roadmap)
- **Agent identity**: issue scoped tokens per agent (see `agent-identity`).
- **MCP security gateway**: deep JSON-RPC inspection (see `mcp-security-gateway`).
- **AI DLP / redaction service** as a standalone mode.
- **Observability**: export OpenTelemetry traces + Prometheus metrics.
- **Model routing / fallback / caching** across multiple providers.
- **Compliance evidence**: feed audit log into `ai-compliance-hub`.

## Ops
- Container image + Helm chart.
- Config hot-reload and a management UI.
- Multi-tenancy with per-tenant policy and budgets.

## Live-unverified and follow-up notes

- The opt-in Ollama proof above was **not executed here**; the OpenAI and
  Anthropic connectors also have no live proof in this slice. Do not treat
  them as verified until run against a real provider/Ollama stack.
- Auth stays shared HS256 with static bearer tokens; no JWKS/Keycloak
  discovery, mTLS, or revocation is implemented yet.
- License/pyproject consistency is resolved: all 20 tracked `LICENSE` files
  match the root AGPL-3.0-only bytes and no first-party `pyproject.toml`
  retains Apache-2.0. Third-party package-lock license metadata was not
  rewritten.
