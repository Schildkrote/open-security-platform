// Bounded MCP caller authentication: a dependency-free HS256 JWT verifier built
// on node:crypto. Deliberately small and strict:
//   - the header `alg` must be exactly "HS256" (no "none", no alg switching),
//   - the signature is compared in constant time,
//   - `exp` is required, `nbf` is enforced whenever present,
//   - `iss` / `aud` are enforced when the operator configures them,
//   - the token must carry the `mcp:invoke` scope,
//   - `sub` is required and becomes the Gateway/audit principal.
// Failure reasons are short stable codes; they never echo token content.
import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const REQUIRED_SCOPE = "mcp:invoke";
export const MIN_SECRET_BYTES = 32;
export const MAX_TOKEN_BYTES = 8192;
export const MAX_SUBJECT_CHARS = 256;
export const MAX_LEEWAY_SECONDS = 60;

export interface AuthConfig {
  secret: Buffer;
  issuer?: string;
  audience?: string;
  leewaySeconds?: number;
}

export type VerifyFailure =
  | "malformed"
  | "bad_alg"
  | "bad_signature"
  | "missing_exp"
  | "expired"
  | "not_yet_valid"
  | "bad_issuer"
  | "bad_audience"
  | "missing_sub"
  | "insufficient_scope";

export type VerifyResult =
  | { ok: true; sub: string; claims: Record<string, unknown> }
  | { ok: false; reason: VerifyFailure };

const B64URL = /^[A-Za-z0-9_-]+$/;

function fail(reason: VerifyFailure): VerifyResult {
  return { ok: false, reason };
}

function decodeSegment(seg: string): Buffer | null {
  if (!B64URL.test(seg)) return null;
  const buf = Buffer.from(seg, "base64url");
  // Reject non-canonical encodings so a signature cannot be malleated.
  return buf.toString("base64url") === seg ? buf : null;
}

function decodeJsonObject(seg: string): Record<string, unknown> | null {
  const buf = decodeSegment(seg);
  if (!buf) return null;
  try {
    const v: unknown = JSON.parse(buf.toString("utf8"));
    return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

// Constant-time string equality that does not leak length: both sides are
// reduced to fixed-size SHA-256 digests before timingSafeEqual.
export function constantTimeEqual(a: string, b: string): boolean {
  const da = createHash("sha256").update(a, "utf8").digest();
  const db = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(da, db);
}

function hasScope(claims: Record<string, unknown>): boolean {
  const scope = claims.scope;
  if (typeof scope === "string" && scope.split(" ").includes(REQUIRED_SCOPE)) return true;
  const scp = claims.scp;
  if (Array.isArray(scp) && scp.includes(REQUIRED_SCOPE)) return true;
  const scopes = claims.scopes;
  if (Array.isArray(scopes) && scopes.includes(REQUIRED_SCOPE)) return true;
  return false;
}

function audienceMatches(aud: unknown, expected: string): boolean {
  if (typeof aud === "string") return aud === expected;
  if (Array.isArray(aud)) return aud.some((a) => a === expected);
  return false;
}

function isNumericDate(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v);
}

// Rejects every C0 control code point (U+0000-U+001F) and DEL (U+007F).
function hasControlCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

export function verifyJwt(token: string, cfg: AuthConfig, nowSeconds: number = Date.now() / 1000): VerifyResult {
  if (typeof token !== "string" || token.length === 0 || token.length > MAX_TOKEN_BYTES) return fail("malformed");
  const parts = token.split(".");
  if (parts.length !== 3) return fail("malformed");
  const [h, p, s] = parts as [string, string, string];

  const header = decodeJsonObject(h);
  if (!header) return fail("malformed");
  if (header.alg !== "HS256") return fail("bad_alg");
  // Unknown critical extensions must be rejected rather than ignored (RFC 7515).
  if ("crit" in header) return fail("malformed");

  const sig = decodeSegment(s);
  if (!sig) return fail("malformed");
  const expected = createHmac("sha256", cfg.secret).update(`${h}.${p}`).digest();
  if (sig.length !== expected.length || !timingSafeEqual(sig, expected)) return fail("bad_signature");

  // Only a correctly signed payload is parsed past this point.
  const claims = decodeJsonObject(p);
  if (!claims) return fail("malformed");

  const leeway = Math.min(Math.max(cfg.leewaySeconds ?? 0, 0), MAX_LEEWAY_SECONDS);
  if (!isNumericDate(claims.exp)) return fail("missing_exp");
  if (nowSeconds >= claims.exp + leeway) return fail("expired");
  if ("nbf" in claims) {
    if (!isNumericDate(claims.nbf)) return fail("malformed");
    if (nowSeconds < claims.nbf - leeway) return fail("not_yet_valid");
  }

  if (cfg.issuer !== undefined && claims.iss !== cfg.issuer) return fail("bad_issuer");
  if (cfg.audience !== undefined && !audienceMatches(claims.aud, cfg.audience)) return fail("bad_audience");

  const sub = claims.sub;
  if (typeof sub !== "string" || sub.length === 0 || sub.length > MAX_SUBJECT_CHARS || hasControlCharacter(sub)) {
    return fail("missing_sub");
  }
  if (!hasScope(claims)) return fail("insufficient_scope");

  return { ok: true, sub, claims };
}

export class AuthConfigError extends Error {}

// loadAuthConfig reads the caller-auth environment. It returns null only for the
// explicit offline-compatibility mode (REQUIRE_AUTH unset/empty and no other
// auth variable set). Anything ambiguous throws so startup fails closed.
export function loadAuthConfig(env: Record<string, string | undefined>): AuthConfig | null {
  const flag = env.REQUIRE_AUTH;
  const authVars = ["AUTH_SECRET", "AUTH_ISSUER", "AUTH_AUDIENCE"].filter((k) => env[k] !== undefined);
  if (flag === undefined || flag === "") {
    if (authVars.length > 0) {
      throw new AuthConfigError(`${authVars.join(", ")} set but REQUIRE_AUTH is not 1; refusing ambiguous auth config`);
    }
    return null;
  }
  if (flag !== "1") throw new AuthConfigError(`REQUIRE_AUTH must be "1" or unset (got an unsupported value)`);

  const secret = env.AUTH_SECRET;
  if (secret === undefined || secret === "") throw new AuthConfigError("REQUIRE_AUTH=1 requires AUTH_SECRET");
  if (Buffer.byteLength(secret, "utf8") < MIN_SECRET_BYTES) {
    throw new AuthConfigError(`AUTH_SECRET must be at least ${MIN_SECRET_BYTES} bytes`);
  }
  const cfg: AuthConfig = { secret: Buffer.from(secret, "utf8") };
  for (const [key, field] of [
    ["AUTH_ISSUER", "issuer"],
    ["AUTH_AUDIENCE", "audience"],
  ] as const) {
    const v = env[key];
    if (v === undefined) continue;
    if (v.trim() === "" || v !== v.trim()) throw new AuthConfigError(`${key} must be a non-empty value without surrounding whitespace`);
    cfg[field] = v;
  }
  return cfg;
}

// Extracts the bearer credential from an Authorization header value.
export function bearerOf(header: string | undefined): string | null {
  if (!header || header.slice(0, 7).toLowerCase() !== "bearer ") return null;
  const t = header.slice(7);
  return t.length > 0 ? t : null;
}
