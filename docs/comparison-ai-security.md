# Vendor Comparison — AI Security

!!! warning "Not a drop-in replacement — yet"
    All components here are **self-contained MVPs** with mock/in-memory
    backends, tagged **v0.1-scaffold**. `agent-sandbox` is part of the
    spine-proven subset (confined execution is exercised end-to-end by
    `make integration`); the others are not. See the
    [maturity legend](comparison.md#maturity-legend).

| Component | Maturity | Comparable vendors / OSS | What it replaces for you |
|---|---|---|---|
| `open-ai-gateway` | 🟥 Scaffold (v0.1-scaffold) | **Commercial:** LiteLLM, Portkey, Kong AI Gateway, Cloudflare AI Gateway, Envoy AI Gateway, Martian. **OSS:** LiteLLM proxy | A hosted LLM gateway/firewall SaaS: policy enforcement, PII/secret redaction, rate limits & budgets, tool registry, and hash-chained audit on every request — self-hosted. For LiteLLM proxy it adds firewall-style policy + tamper-evident audit; today at reference-implementation depth. |
| `mcp-security-gateway` | 🟥 Scaffold (v0.1-scaffold) | **Commercial:** Lasso Security, Invariant Labs, Docker MCP Gateway/Toolkit, Cloudflare MCP portal, Oso. **Emerging OSS:** mcp-proxy, mcp-guardian | An MCP security layer: tool registry with allowlists, policy, secret injection, egress filtering, and tool-poisoning detection between your agents and MCP servers. The category is young — this is an OSS entry point, not a parity product. |
| `rag-authorization` | 🟥 Scaffold (v0.1-scaffold) | **Commercial:** Oso, Permit.io, Cerbos, AuthZed/SpiceDB, OpenFGA, Varonis (data-side), Microsoft Purview DSPM for AI | Document-level authorization for RAG: ACL retrieval filtering, sensitivity labels, automatic classification, and overexposure detection — so the retriever cannot leak documents the asking principal may not see. Unlike general policy engines (OpenFGA/Cerbos), it is retrieval-pipeline-shaped; unlike DSPM tools, it enforces at query time. |
| `agent-sandbox` | 🟨 Spine-proven subset (v0.1-scaffold) | **Commercial:** E2B, Daytona, Modal, Cloudflare Workers/Sandbox. **OSS isolation tech:** gVisor, Firecracker, Kata Containers | A hosted agent-execution cloud (E2B/Daytona/Modal): confined fs/net/shell with resource limits, session recording, and snapshot/rollback, self-hosted. Note: it is a Python confinement layer — it does not (yet) wrap kernel-level isolators like gVisor/Firecracker/Kata. |
| `ai-access-broker` | 🟥 Scaffold (v0.1-scaffold) | **Commercial:** Okta / AI access governance, Microsoft Entra AI access, Zscaler AI, Netskope AI CASB, Harmony (Check Point), Prompt Security | An employee-AI-access gateway: SSO into an approved AI app catalog, approval workflows, DLP/redaction proxy, data-residency controls, and usage/spend tracking — instead of bolt-on AI CASB features on an existing SASE stack. |

## Scope and honesty caveats

All five components remain **v0.1-scaffold** reference implementations with
mock/in-memory defaults and offline tests; none is production-ready and none
claims OIAF integration. Only `agent-sandbox` is part of the spine-proven
subset. The two gateways have real local auth/audit code, but the same
threat-model limits apply to both:

- **Gateway auth (shared HS256 only)**: `open-ai-gateway` protects `/v1/*`
  with scope `gateway:invoke` and `/admin/tools` with `gateway:admin`, with
  `/healthz` public; its shared verifier requires a numeric `exp`, enforces
  optional `nbf`, and rejects malformed or non-positive `iat` when `iat` is
  present. `mcp-security-gateway` protects `/mcp` with scope `mcp:invoke`
  (claims: `sub`, required numeric `exp`, optional `nbf`/`iss`/`aud`, scope
  supplied via a space-delimited `scope` string or an array in `scp` or
  `scopes`; bearer scheme matched case-insensitively) and all `/admin/*` with a
  separate raw `ADMIN_TOKEN`, with `/healthz` public. There is **no JWKS,
  Keycloak/OIDC discovery, mTLS, or revocation**; credentials are static bearer
  tokens.
- **Auth-config hygiene**: `open-ai-gateway` rejects
  `auth_secret`/`OSP_AUTH_SECRET` values with leading or trailing whitespace
  (including whitespace-only values) at startup, preserves internal whitespace,
  and never echoes the secret in configuration errors; `require_auth: true`
  with an empty secret fails closed. `mcp-security-gateway` fails startup
  closed on ambiguous or unsupported auth configuration without echoing
  `AUTH_SECRET`.
- **Default modes are not network-safe**: the open gateway's auth-disabled
  passthrough mode, the MCP gateway's offline-compatibility mode, and
  unauthenticated MCP admin when `ADMIN_TOKEN` is unset on loopback (which can
  spawn `stdio:` servers) are for trusted local development only. The MCP
  gateway refuses to start without `ADMIN_TOKEN` on a non-loopback host.
- **Audit is unkeyed SHA-256**: the gateways verify hash-chained audit records
  (open gateway at startup/resume before serving; MCP on request via
  `/admin/audit/verify`). The chain detects tested local modifications and
  framing/deletion/reorder edits, but not a writer replacing the file/DB with a
  fresh internally consistent chain or truncating whole records. There is no
  WORM storage, external anchor, or continuous monitoring.
- **Verified vs live-unverified**: gateway auth tests and audit
  restart/resume/tamper tests run offline (`make verify`). The opt-in Ollama
  proof is available in `live/proofs/ollama.sh` but requires Docker/Ollama and
  `OSP_LIVE_OLLAMA=1`; it was **not run** here. Real third-party MCP server
  interop remains unverified.
- **License alignment**: the root `LICENSE` is the canonical AGPL-3.0-only
  text, and all first-party component `LICENSE` files, Python `pyproject.toml`
  license declarations, Node `package.json` manifests, and workspace entries in
  `package-lock.json` are aligned to `AGPL-3.0-only`. No first-party component
  `LICENSE` or `pyproject.toml` license mismatch remains. Third-party
  dependency license metadata in `package-lock.json` (for example the root
  `@biomejs/biome` devDependency and its platform binaries, listed as
  `MIT OR Apache-2.0`) describes upstream packages and is not first-party
  license drift.
