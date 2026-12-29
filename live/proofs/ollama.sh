#!/usr/bin/env bash
# Proof: open-ai-gateway -> Ollama (REAL provider path).
#
# The gateway selects its upstream at startup from OSP_LLM_PROVIDER (main.go):
# with "ollama" it builds provider.Ollama via provider.FromEnv — the Real
# connector, whose Endpoint() is OLLAMA_BASE_URL + /v1/chat/completions — and
# proxies every /v1/ request through the full policy -> rate-limit -> redact ->
# forward -> audit pipeline. This proof runs the ACTUAL gateway binary against
# the local Ollama container and asserts a completion round-trip plus a real
# audit record. No client is reimplemented.
#
# OPT-IN: this proof is skipped by default. Set OSP_LIVE_OLLAMA=1 (or run
# `make -C live proof-ollama`, which sets it deliberately) to run it against
# the local Docker/Ollama stack.
set -euo pipefail
# Do not emit an xtrace of the ephemeral token, and restrict files created
# below even though the token itself is never written to disk.
set +x
umask 077

if [[ "${OSP_LIVE_OLLAMA:-}" != "1" ]]; then
  printf 'SKIP: ollama proof not run (set OSP_LIVE_OLLAMA=1 to opt in; needs Docker/Ollama)\n'
  exit 0
fi

# shellcheck source=/dev/null
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../scripts/common.sh"
require_cmds go curl python3
load_env
ensure_tmp

GW_LISTEN="127.0.0.1:18081"
GW_HOST="http://$GW_LISTEN"
GW_BIN="$LIVE_TMP/open-ai-gateway"
GW_CFG="$LIVE_TMP/gateway-config.json"
GW_AUDIT="$LIVE_TMP/gateway-audit.jsonl"
GW_LOG="$LIVE_TMP/gateway.log"
MODEL="${OLLAMA_MODEL:-smollm2:135m}"
AUTH_ISSUER="osp-live-proof"
AUTH_AUDIENCE="open-ai-gateway"

# Generate the HS256 signing secret in memory only. It is passed to the
# gateway via OSP_AUTH_SECRET (environment, never written to a file) and is
# used to mint an ephemeral gateway:invoke token with Python's stdlib. No
# secret or token is persisted under live/tmp, live/.env, or anywhere else.
AUTH_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
TOKEN="$(printf '%s' "$AUTH_SECRET" | python3 -c '
import base64, hashlib, hmac, json, sys, time

def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

issuer, audience = sys.argv[1], sys.argv[2]
secret = sys.stdin.read().encode("utf-8")
now = int(time.time())
header = {"alg": "HS256", "typ": "JWT"}
payload = {
    "sub": "osp-live-proof",
    "iss": issuer,
    "aud": audience,
    "scopes": ["gateway:invoke"],
    "iat": now,
    "exp": now + 300,
}
signing_input = (
    b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    + "."
    + b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
)
sig = hmac.new(secret, signing_input.encode("ascii"), hashlib.sha256).digest()
print(signing_input + "." + b64url(sig))
' "$AUTH_ISSUER" "$AUTH_AUDIENCE")"

step "Waiting for Ollama health"
wait_url "ollama" "http://127.0.0.1:11434/api/tags" 120 200

step "Ensuring model '$MODEL' is present (pulls over HTTP; small model, first run downloads)"
PULL_BODY="{\"model\":\"$MODEL\",\"stream\":false}"
PULL_OUT="$(curl -s --max-time 900 -X POST http://127.0.0.1:11434/api/pull \
  -H 'content-type: application/json' -d "$PULL_BODY")"
echo "$PULL_OUT" | grep -q '"status":"success"' \
  || die "ollama pull failed for $MODEL: $PULL_OUT"
log "model ready"

step "Building open-ai-gateway (real provider connectors compiled in)"
( cd "$REPO_ROOT/ai-security/open-ai-gateway" && go build -o "$GW_BIN" . ) \
  || die "go build open-ai-gateway failed"

step "Starting gateway with OSP_LLM_PROVIDER=ollama and require_auth (Real provider + JWT auth)"
cat > "$GW_CFG" <<EOF
{
  "listen": "$GW_LISTEN",
  "use_mock_upstream": false,
  "audit_file": "$GW_AUDIT",
  "require_auth": true,
  "auth_issuer": "$AUTH_ISSUER",
  "auth_audience": "$AUTH_AUDIENCE"
}
EOF
OSP_LLM_PROVIDER=ollama OLLAMA_BASE_URL="http://127.0.0.1:11434" \
  OSP_AUTH_SECRET="$AUTH_SECRET" \
  "$GW_BIN" -config "$GW_CFG" >"$GW_LOG" 2>&1 &
GW_PID=$!
# shellcheck disable=SC2329  # invoked via trap EXIT
cleanup() { kill "$GW_PID" 2>/dev/null || true; wait "$GW_PID" 2>/dev/null || true; }
trap cleanup EXIT

sleep 1
# The gateway logs the selected provider + resolved upstream endpoint.
grep -q "LLM provider ollama -> http://127.0.0.1:11434/v1/chat/completions" "$GW_LOG" \
  || die "gateway did not select the ollama real provider (log: $(cat "$GW_LOG"))"
log "confirmed: gateway routed to the Real Ollama connector endpoint"

wait_url "open-ai-gateway" "$GW_HOST/healthz" 30 200

step "Asserting an unauthenticated request is rejected before authenticated success"
UNAUTH_FILE="$LIVE_TMP/gateway-unauth-resp.json"
UNAUTH_CODE="$(curl -s -o "$UNAUTH_FILE" -w '%{http_code}' --max-time 30 \
  -X POST "$GW_HOST/v1/chat/completions" \
  -H 'content-type: application/json' \
  -d "{\"model\":\"$MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"Reply with one word: OSP\"}]}")"
[[ "$UNAUTH_CODE" == "401" ]] \
  || die "unauthenticated request was not rejected with 401 (HTTP $UNAUTH_CODE, body: $(cat "$UNAUTH_FILE"))"
log "confirmed: unauthenticated request rejected with HTTP 401"

step "Round-tripping a chat completion through the gateway -> Ollama"
RESP_FILE="$LIVE_TMP/gateway-resp.json"
# Feed the bearer token to curl over stdin via --config - so it never appears
# in argv/process listings, on disk, or in logs. -q ignores any user curlrc.
CODE="$(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | \
  curl -q --config - -s -o "$RESP_FILE" -w '%{http_code}' --max-time 120 \
    -X POST "$GW_HOST/v1/chat/completions" \
    -H 'content-type: application/json' \
    -d "{\"model\":\"$MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"Reply with one word: OSP\"}]}")"
[[ "$CODE" == "200" ]] || die "gateway returned HTTP $CODE (body: $(cat "$RESP_FILE"))"

CONTENT="$(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
choices = d.get("choices") or []
print((choices[0].get("message") or {}).get("content", "").strip())
' "$RESP_FILE")"
[[ -n "$CONTENT" ]] || die "completion contained no message content (body: $(cat "$RESP_FILE"))"
log "completion received (${#CONTENT} chars)"

step "Asserting the gateway audited the proxied decision"
grep -q "\"model\":\"$MODEL\"" "$GW_AUDIT" || die "no audit record for model $MODEL in $GW_AUDIT"
grep -q '"action":"allow"' "$GW_AUDIT" || die "audit record does not show an allowed action"
log "audit trail records the allowed proxied request"

pass "open-ai-gateway rejected an unauthenticated request, then proxied an authenticated completion through the Real Ollama provider connector and audited it"
