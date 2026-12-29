import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createServer, type Server } from "node:http";
import { spawnSync } from "node:child_process";
import { openDB, type DB } from "../src/db.ts";
import { buildHandler, defaultPolicy } from "../src/server.ts";
import { Gateway } from "../src/gateway.ts";
import * as registry from "../src/registry.ts";
import * as audit from "../src/audit.ts";
import { AuthConfigError, bearerOf, constantTimeEqual, loadAuthConfig, verifyJwt, type AuthConfig } from "../src/auth.ts";

const SECRET = "test-secret-test-secret-test-secret-0123456789";
const cfg: AuthConfig = { secret: Buffer.from(SECRET) };
const NOW = Math.floor(Date.now() / 1000);

const b64 = (v: unknown) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");

function mint(claims: Record<string, unknown>, opts: { header?: Record<string, unknown>; secret?: string } = {}): string {
  const h = b64(opts.header ?? { alg: "HS256", typ: "JWT" });
  const p = b64(claims);
  const sig = createHmac("sha256", opts.secret ?? SECRET).update(`${h}.${p}`).digest("base64url");
  return `${h}.${p}.${sig}`;
}

const good = (extra: Record<string, unknown> = {}) => ({
  sub: "alice",
  scope: "openid mcp:invoke",
  exp: NOW + 300,
  ...extra,
});

// --- verifier -------------------------------------------------------------

test("verifyJwt: accepts a valid scoped token and returns sub", () => {
  const r = verifyJwt(mint(good()), cfg);
  assert.ok(r.ok);
  assert.equal(r.ok && r.sub, "alice");
});

test("verifyJwt: accepts scp array scope and aud array", () => {
  const t = mint(good({ scope: undefined, scp: ["mcp:invoke"], aud: ["x", "gw"] }));
  assert.ok(verifyJwt(t, { ...cfg, audience: "gw" }).ok);
});

test("verifyJwt: accepts scopes array scope", () => {
  assert.ok(verifyJwt(mint(good({ scope: undefined, scopes: ["mcp:invoke"] })), cfg).ok);
  assert.ok(verifyJwt(mint(good({ scopes: ["mcp:invoke"] })), cfg).ok);
  assert.ok(verifyJwt(mint(good({ scope: undefined, scp: ["mcp:read"], scopes: ["mcp:invoke"] })), cfg).ok);
});

test("verifyJwt: rejects missing or malformed scopes array", () => {
  for (const scopes of [undefined, [], ["mcp:read"], "mcp:invoke", null, { 0: "mcp:invoke" }]) {
    assert.deepEqual(verifyJwt(mint(good({ scope: undefined, scopes })), cfg), { ok: false, reason: "insufficient_scope" });
  }
});

test("verifyJwt: missing or wrong scope is insufficient_scope", () => {
  for (const claims of [good({ scope: undefined }), good({ scope: "mcp:read" }), good({ scope: "mcp:invoke2" }), good({ scope: ["mcp:invoke"] })]) {
    assert.deepEqual(verifyJwt(mint(claims), cfg), { ok: false, reason: "insufficient_scope" });
  }
});

test("bearerOf: scheme is case-insensitive and token must be non-empty", () => {
  for (const scheme of ["Bearer", "bearer", "BEARER", "bEaReR"]) {
    assert.equal(bearerOf(`${scheme} abc.def.ghi`), "abc.def.ghi");
  }
  for (const header of [undefined, "", "Bearer", "Bearer ", "Basic abc", "Bearerabc", "Bearer\tabc"]) {
    assert.equal(bearerOf(header), null, JSON.stringify(header));
  }
  assert.equal(bearerOf("Bearer   "), "  ");
  assert.deepEqual(verifyJwt("  ", cfg), { ok: false, reason: "malformed" });
});

test("verifyJwt: exp is required and enforced", () => {
  assert.deepEqual(verifyJwt(mint(good({ exp: undefined })), cfg), { ok: false, reason: "missing_exp" });
  assert.deepEqual(verifyJwt(mint(good({ exp: "9999999999" })), cfg), { ok: false, reason: "missing_exp" });
  assert.deepEqual(verifyJwt(mint(good({ exp: NOW - 1 })), cfg), { ok: false, reason: "expired" });
  assert.deepEqual(verifyJwt(mint(good({ exp: NOW })), cfg, NOW), { ok: false, reason: "expired" });
});

test("verifyJwt: nbf in the future is rejected, past accepted, non-numeric rejected", () => {
  assert.deepEqual(verifyJwt(mint(good({ nbf: NOW + 120 })), cfg), { ok: false, reason: "not_yet_valid" });
  assert.ok(verifyJwt(mint(good({ nbf: NOW - 10 })), cfg).ok);
  assert.deepEqual(verifyJwt(mint(good({ nbf: "0" })), cfg), { ok: false, reason: "malformed" });
});

test("verifyJwt: leeway is bounded", () => {
  const t = mint(good({ exp: NOW - 30 }));
  assert.ok(verifyJwt(t, { ...cfg, leewaySeconds: 60 }).ok);
  assert.equal(verifyJwt(mint(good({ exp: NOW - 3600 })), { ...cfg, leewaySeconds: 1e9 }).ok, false);
});

test("verifyJwt: issuer and audience enforced only when configured", () => {
  assert.ok(verifyJwt(mint(good({ iss: "other", aud: "other" })), cfg).ok);
  const strict = { ...cfg, issuer: "idp", audience: "gw" };
  assert.ok(verifyJwt(mint(good({ iss: "idp", aud: "gw" })), strict).ok);
  assert.deepEqual(verifyJwt(mint(good({ aud: "gw" })), strict), { ok: false, reason: "bad_issuer" });
  assert.deepEqual(verifyJwt(mint(good({ iss: "evil", aud: "gw" })), strict), { ok: false, reason: "bad_issuer" });
  assert.deepEqual(verifyJwt(mint(good({ iss: "idp" })), strict), { ok: false, reason: "bad_audience" });
  assert.deepEqual(verifyJwt(mint(good({ iss: "idp", aud: "nope" })), strict), { ok: false, reason: "bad_audience" });
  assert.deepEqual(verifyJwt(mint(good({ iss: "idp", aud: ["a", "b"] })), strict), { ok: false, reason: "bad_audience" });
});

test("verifyJwt: alg attacks (none, HS384, RS256, case, missing) are rejected", () => {
  for (const alg of ["none", "None", "HS384", "HS512", "RS256", "hs256", ""]) {
    assert.deepEqual(verifyJwt(mint(good(), { header: { alg } }), cfg), { ok: false, reason: "bad_alg" }, alg);
  }
  assert.deepEqual(verifyJwt(mint(good(), { header: { typ: "JWT" } }), cfg), { ok: false, reason: "bad_alg" });
  // unsigned alg=none token with empty signature
  assert.equal(verifyJwt(`${b64({ alg: "none" })}.${b64(good())}.`, cfg).ok, false);
  assert.equal(verifyJwt(mint(good(), { header: { alg: "HS256", crit: ["x"] } }), cfg).ok, false);
});

test("verifyJwt: signature attacks are rejected", () => {
  assert.deepEqual(verifyJwt(mint(good(), { secret: "x".repeat(40) }), cfg), { ok: false, reason: "bad_signature" });
  const t = mint(good());
  const [h, , s] = t.split(".");
  // payload swapped, original signature kept
  const forged = `${h}.${b64(good({ sub: "admin" }))}.${s}`;
  assert.deepEqual(verifyJwt(forged, cfg), { ok: false, reason: "bad_signature" });
  // truncated / extended / empty signature
  assert.equal(verifyJwt(t.slice(0, -4), cfg).ok, false);
  assert.equal(verifyJwt(`${t}AAAA`, cfg).ok, false);
  assert.equal(verifyJwt(`${h}.${t.split(".")[1]}.`, cfg).ok, false);
});

test("verifyJwt: malformed inputs are rejected", () => {
  for (const t of ["", "a.b", "a.b.c.d", "!!!.???.***", "x".repeat(9000), `${b64("[]")}.${b64({})}.AAAA`, `${b64("not json")}.${b64({})}.AAAA`]) {
    assert.equal(verifyJwt(t, cfg).ok, false);
  }
  // signed but payload not an object
  const h = b64({ alg: "HS256" });
  const p = b64("[1]");
  const sig = createHmac("sha256", SECRET).update(`${h}.${p}`).digest("base64url");
  assert.deepEqual(verifyJwt(`${h}.${p}.${sig}`, cfg), { ok: false, reason: "malformed" });
});

test("verifyJwt: sub is required, bounded, and control-char free", () => {
  for (const sub of [undefined, "", 7, "a".repeat(300), "al\nice"]) {
    assert.deepEqual(verifyJwt(mint(good({ sub })), cfg), { ok: false, reason: "missing_sub" });
  }
});

test("constantTimeEqual handles differing lengths", () => {
  assert.equal(constantTimeEqual("abc", "abc"), true);
  assert.equal(constantTimeEqual("abc", "abcd"), false);
  assert.equal(constantTimeEqual("", "a"), false);
});

// --- config ---------------------------------------------------------------

test("loadAuthConfig: offline default is null; valid config parses", () => {
  assert.equal(loadAuthConfig({}), null);
  assert.equal(loadAuthConfig({ REQUIRE_AUTH: "" }), null);
  const c = loadAuthConfig({ REQUIRE_AUTH: "1", AUTH_SECRET: SECRET, AUTH_ISSUER: "idp", AUTH_AUDIENCE: "gw" });
  assert.equal(c?.issuer, "idp");
  assert.equal(c?.audience, "gw");
});

test("loadAuthConfig: malformed config throws AuthConfigError", () => {
  const bad: Array<[Record<string, string>, RegExp]> = [
    [{ REQUIRE_AUTH: "1" }, /REQUIRE_AUTH=1 requires AUTH_SECRET/],
    [{ REQUIRE_AUTH: "1", AUTH_SECRET: "" }, /REQUIRE_AUTH=1 requires AUTH_SECRET/],
    [{ REQUIRE_AUTH: "1", AUTH_SECRET: "short" }, /AUTH_SECRET must be at least 32 bytes/],
    [{ REQUIRE_AUTH: "true", AUTH_SECRET: SECRET }, /REQUIRE_AUTH must be "1" or unset/],
    [{ REQUIRE_AUTH: "0", AUTH_SECRET: SECRET }, /REQUIRE_AUTH must be "1" or unset/],
    [{ REQUIRE_AUTH: "1", AUTH_SECRET: SECRET, AUTH_ISSUER: "" }, /AUTH_ISSUER must be a non-empty value without surrounding whitespace/],
    [{ REQUIRE_AUTH: "1", AUTH_SECRET: SECRET, AUTH_AUDIENCE: " gw" }, /AUTH_AUDIENCE must be a non-empty value without surrounding whitespace/],
    [{ AUTH_SECRET: SECRET }, /AUTH_SECRET set but REQUIRE_AUTH is not 1; refusing ambiguous auth config/],
    [{ AUTH_ISSUER: "idp" }, /AUTH_ISSUER set but REQUIRE_AUTH is not 1; refusing ambiguous auth config/],
  ];
  for (const [env, pattern] of bad) {
    assert.throws(
      () => loadAuthConfig(env),
      (err: unknown) => {
        assert.ok(err instanceof AuthConfigError, JSON.stringify(env));
        assert.match((err as Error).message, pattern, JSON.stringify(env));
        assert.ok(!(err as Error).message.includes(SECRET), `error leaked AUTH_SECRET for ${JSON.stringify(env)}`);
        return true;
      },
      JSON.stringify(env),
    );
  }
});

const serverPath = `${import.meta.dirname}/../src/server.ts`;
function startServer(env: Record<string, string>) {
  // PORT 0 so a (wrongly) successful start cannot collide; timeout bounds it.
  return spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", serverPath], {
    env: { PATH: process.env.PATH ?? "", PORT: "0", ...env },
    encoding: "utf8",
    timeout: 1500,
  });
}

test("startup fails closed on missing/invalid/malformed auth config", () => {
  for (const env of [
    { REQUIRE_AUTH: "1" },
    { REQUIRE_AUTH: "1", AUTH_SECRET: "short" },
    { REQUIRE_AUTH: "yes", AUTH_SECRET: SECRET },
    { REQUIRE_AUTH: "1", AUTH_SECRET: SECRET, AUTH_ISSUER: "" },
    { AUTH_SECRET: SECRET },
  ]) {
    const r = startServer(env);
    assert.equal(r.status, 1, JSON.stringify(env));
    assert.match(r.stderr, /refusing to start/);
    assert.ok(!r.stderr.includes(SECRET));
  }
});

test("startup with valid auth config boots (killed by timeout, not exit 1)", () => {
  const r = startServer({ REQUIRE_AUTH: "1", AUTH_SECRET: SECRET });
  assert.notEqual(r.status, 1);
  assert.match(r.stdout, /caller auth on/);
});

// --- HTTP integration -------------------------------------------------------

function listen(auth: AuthConfig | null, adminToken?: string) {
  const db = openDB();
  registry.registerServer(db, { id: "srv", name: "Demo" });
  registry.registerTool(db, { name: "search", server_id: "srv", description: "Search" });
  const gw = new Gateway(db, defaultPolicy, { requireAuth: auth !== null });
  return new Promise<{ server: Server; base: string; db: DB }>((resolve) => {
    const server = createServer(buildHandler(db, gw, adminToken, auth));
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({ server, base: `http://127.0.0.1:${port}`, db });
    });
  });
}

async function call(base: string, token: string | null, method = "tools/call", params: unknown = { name: "search", arguments: {} }) {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token !== null) headers.authorization = `Bearer ${token}`;
  const res = await fetch(`${base}/mcp`, { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  return { status: res.status, body: (await res.json()) as any };
}

test("HTTP auth: valid token succeeds and audit principal is sub, not the token", async () => {
  const { server, base, db } = await listen(cfg);
  try {
    const token = mint(good({ sub: "svc-agent-7" }));
    const r = await call(base, token);
    assert.equal(r.status, 200);
    assert.ok(r.body.result.content);
    const rows = audit.recent(db) as Array<Record<string, unknown>>;
    assert.ok(rows.some((x) => x.principal === "svc-agent-7" && x.decision === "allow"));
    for (const row of rows) assert.ok(!JSON.stringify(row).includes(token));
    assert.equal(audit.verifyChain(db).valid, true);
  } finally {
    server.close();
  }
});

test("HTTP auth: authenticated malformed JSON returns generic 400 with no marker leakage", async () => {
  const { server, base, db } = await listen(cfg);
  try {
    const token = mint(good({ sub: "malformed-json-client" }));
    const marker = "MALFORMED_BODY_MARKER_7c1e9b5a_unique";
    const body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"note":"${marker}"`;
    const res = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body,
    });
    assert.equal(res.status, 400);
    const text = await res.text();
    assert.ok(!text.includes(marker), "response leaked malformed request body");
    assert.ok(!text.includes(token), "response leaked bearer token");
    assert.deepEqual(JSON.parse(text), { error: "bad request" });
    const rows = audit.recent(db) as Array<Record<string, unknown>>;
    assert.ok(!JSON.stringify(rows).includes(marker));
    assert.ok(!JSON.stringify(rows).includes(token));
  } finally {
    server.close();
  }
});

test("HTTP auth: missing, malformed, wrong-scope, expired, nbf, alg, signature are refused", async () => {
  const { server, base, db } = await listen({ ...cfg, issuer: "idp", audience: "gw" });
  const claims = (extra: Record<string, unknown> = {}) => good({ iss: "idp", aud: "gw", ...extra });
  try {
    assert.ok((await call(base, mint(claims()))).body.result);
    const cases: Array<[string, string | null, number]> = [
      ["missing", null, 401],
      ["opaque", "opaque-raw-token", 401],
      ["scope", mint(claims({ scope: "mcp:read" })), 403],
      ["expired", mint(claims({ exp: NOW - 5 })), 401],
      ["nbf", mint(claims({ nbf: NOW + 600 })), 401],
      ["iss", mint(claims({ iss: "evil" })), 401],
      ["aud", mint(claims({ aud: "evil" })), 401],
      ["alg", mint(claims(), { header: { alg: "none" } }), 401],
      ["sig", mint(claims(), { secret: "y".repeat(40) }), 401],
    ];
    for (const [name, tok, status] of cases) {
      const r = await call(base, tok);
      assert.equal(r.status, status, name);
      assert.equal(r.body.result, undefined, name);
      assert.ok(r.body.error, name);
    }
    const rows = audit.recent(db) as Array<Record<string, unknown>>;
    assert.equal(rows.filter((x) => x.decision === "unauthorized").length, cases.length);
    assert.ok(!JSON.stringify(rows).includes("opaque-raw-token"));
  } finally {
    server.close();
  }
});

test("HTTP auth: bearer scheme is case-insensitive", async () => {
  const { server, base } = await listen(cfg);
  try {
    const token = mint(good());
    for (const scheme of ["Bearer", "bearer", "BEARER", "bEaReR"]) {
      const res = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `${scheme} ${token}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "search", arguments: {} } }),
      });
      assert.equal(res.status, 200, scheme);
      const body = (await res.json()) as { result?: unknown };
      assert.ok(body.result, scheme);
    }
  } finally {
    server.close();
  }
});

test("HTTP auth: /healthz stays open; /admin still needs ADMIN_TOKEN and ignores JWTs", async () => {
  const { server, base } = await listen(cfg, "admin-secret");
  try {
    assert.equal((await fetch(`${base}/healthz`)).status, 200);
    assert.equal((await fetch(`${base}/admin/audit`)).status, 401);
    const jwt = mint(good());
    assert.equal((await fetch(`${base}/admin/audit`, { headers: { authorization: `Bearer ${jwt}` } })).status, 401);
    // same-prefix and longer/shorter tokens are refused
    for (const t of ["admin-secre", "admin-secret!", "x"]) {
      assert.equal((await fetch(`${base}/admin/audit`, { headers: { authorization: `Bearer ${t}` } })).status, 401);
    }
    assert.equal((await fetch(`${base}/admin/audit`, { headers: { authorization: "Bearer admin-secret" } })).status, 200);
  } finally {
    server.close();
  }
});

test("offline defaults: REQUIRE_AUTH unset keeps legacy /mcp behaviour", async () => {
  const { server, base } = await listen(null);
  try {
    assert.equal((await call(base, null, "tools/list", {})).status, 200);
    assert.equal((await call(base, "alice", "tools/list", {})).status, 200);
    assert.equal((await fetch(`${base}/healthz`)).status, 200);
  } finally {
    server.close();
  }
});
