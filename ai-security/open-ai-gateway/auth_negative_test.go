// Copyright 2026 open-security-platform Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Schildkrote/open-ai-gateway/internal/registry"
	"github.com/Schildkrote/platform/auth"
)

// negativeAuthPayload returns a fully valid claim set (both scopes) so that a
// negative-auth case can only fail for the property under test, never because a
// scope or a required claim was omitted by accident.
func negativeAuthPayload(now time.Time) map[string]any {
	return map[string]any{
		"sub":    "test-subject",
		"iss":    protectedIssuer,
		"aud":    protectedAudience,
		"scopes": []string{"gateway:invoke", "gateway:admin"},
		"iat":    now.Unix(),
		"exp":    now.Add(time.Hour).Unix(),
	}
}

// negativeAuthHS384 signs a token with a genuine HMAC-SHA384 signature but a
// header that advertises HS384. The gateway is HS256-only and must reject the
// algorithm from the header, not merely fail a signature comparison.
func negativeAuthHS384(t *testing.T, payload map[string]any, secret string) string {
	t.Helper()
	hb, err := json.Marshal(map[string]any{"alg": "HS384", "typ": "JWT"})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	mac := hmac.New(sha512.New384, []byte(secret))
	_, _ = mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// negativeAuthAlgNoneUnsigned builds the classic unsigned alg=none token with
// an empty signature segment.
func negativeAuthAlgNoneUnsigned(t *testing.T, payload map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb) + "."
}

type negativeAuthRoute struct {
	name   string
	method string
	target string
	body   string
}

func negativeAuthRoutes() []negativeAuthRoute {
	return []negativeAuthRoute{
		{"invocation", http.MethodPost, "/v1/chat/completions", `{"model":"m","messages":[]}`},
		{"models", http.MethodGet, "/v1/models", ""},
		{"admin read", http.MethodGet, "/admin/tools", ""},
		{"admin write", http.MethodPost, "/admin/tools", `{"name":"injected","kind":"http","risk":"low","allowed":true}`},
	}
}

func assertNegativeAuthNoSideEffects(t *testing.T, gw *stubGateway, reg *registry.Registry, body string) {
	t.Helper()
	if gw.reached {
		t.Errorf("request reached the inference gateway")
	}
	assertNoRegistryDisclosure(t, body)
	if _, ok := reg.Get("injected"); ok {
		t.Errorf("request mutated the tool registry")
	}
	if len(reg.List()) != 1 {
		t.Errorf("tool registry changed: %v", reg.List())
	}
}

// TestNegativeAuthMatrixRejectsBadCredentials is the core 401 matrix: every
// credential failure mode must be rejected exactly once, before either the
// inference handler or the admin handler can run, on all protected routes.
func TestNegativeAuthMatrixRejectsBadCredentials(t *testing.T) {
	now := time.Now()
	bothScopes := func(c *auth.Claims) {
		c.Scopes = []string{"gateway:invoke", "gateway:admin"}
	}

	cases := []struct {
		name   string
		header func(t *testing.T) string
	}{
		{
			"missing credential",
			func(*testing.T) string { return "" },
		},
		{
			"malformed header no scheme",
			func(*testing.T) string { return "not-a-bearer-token" },
		},
		{
			"malformed header wrong scheme",
			func(*testing.T) string { return "Basic dXNlcjpwYXNz" },
		},
		{
			"malformed header empty bearer",
			func(*testing.T) string { return "Bearer " },
		},
		{
			"malformed token not a jwt",
			func(*testing.T) string { return "Bearer definitely-not-a-jwt" },
		},
		{
			"malformed token two segments",
			func(*testing.T) string { return "Bearer a.b" },
		},
		{
			"malformed token invalid base64",
			func(*testing.T) string { return "Bearer !!!.@@@.###" },
		},
		{
			"expired",
			func(t *testing.T) string {
				return "Bearer " + signClaims(t, protectedSecret, func(c *auth.Claims) {
					bothScopes(c)
					c.Expires = now.Add(-time.Minute).Unix()
				})
			},
		},
		{
			"missing exp",
			func(t *testing.T) string {
				return "Bearer " + signClaims(t, protectedSecret, func(c *auth.Claims) {
					bothScopes(c)
					c.Expires = 0
				})
			},
		},
		{
			"future nbf",
			func(t *testing.T) string {
				payload := negativeAuthPayload(now)
				payload["nbf"] = now.Add(time.Hour).Unix()
				return "Bearer " + rawJWT(t, map[string]any{"alg": "HS256", "typ": "JWT"}, payload, protectedSecret)
			},
		},
		{
			"wrong issuer",
			func(t *testing.T) string {
				return "Bearer " + signClaims(t, protectedSecret, func(c *auth.Claims) {
					bothScopes(c)
					c.Issuer = "https://wrong-issuer.example.test"
				})
			},
		},
		{
			"wrong audience",
			func(t *testing.T) string {
				return "Bearer " + signClaims(t, protectedSecret, func(c *auth.Claims) {
					bothScopes(c)
					c.Audience = "wrong-audience"
				})
			},
		},
		{
			"alg none signed with secret",
			func(t *testing.T) string {
				return "Bearer " + rawJWT(t,
					map[string]any{"alg": "none", "typ": "JWT"},
					negativeAuthPayload(now),
					protectedSecret)
			},
		},
		{
			"alg none unsigned",
			func(t *testing.T) string {
				return "Bearer " + negativeAuthAlgNoneUnsigned(t, negativeAuthPayload(now))
			},
		},
		{
			"alg HS384",
			func(t *testing.T) string {
				return "Bearer " + negativeAuthHS384(t, negativeAuthPayload(now), protectedSecret)
			},
		},
		{
			"alg RS256 confusion signed with HS256 secret",
			func(t *testing.T) string {
				return "Bearer " + rawJWT(t,
					map[string]any{"alg": "RS256", "typ": "JWT"},
					negativeAuthPayload(now),
					protectedSecret)
			},
		},
		{
			"wrong secret",
			func(t *testing.T) string {
				return "Bearer " + scopedToken(t, "wrong-secret", []string{"gateway:invoke", "gateway:admin"})
			},
		},
	}

	routes := negativeAuthRoutes()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, route := range routes {
				t.Run(route.name, func(t *testing.T) {
					gw := &stubGateway{}
					reg := registryWithSecretTool(t)
					mux := buildMux(gw, reg, protectedConfig())

					rr := serveRequest(mux, route.method, route.target, tc.header(t), route.body)
					if rr.Code != http.StatusUnauthorized {
						t.Errorf("%s %s = %d %q, want 401", route.method, route.target, rr.Code, rr.Body.String())
					}
					assertNegativeAuthNoSideEffects(t, gw, reg, rr.Body.String())
				})
			}
		})
	}
}

// TestNegativeAuthMatrixWrongScopeReturns403 pins the 401/403 split: a
// well-formed token for the right issuer/audience is authenticated, so a
// missing or mismatched scope must be 403 (never 401 and never allowed through).
func TestNegativeAuthMatrixWrongScopeReturns403(t *testing.T) {
	type wrongScopeCase struct {
		name   string
		scopes []string
	}
	invokeWrong := []wrongScopeCase{
		{"admin scope", []string{"gateway:admin"}},
		{"near-miss scope", []string{"gateway:invoke:read"}},
		{"no scopes", nil},
	}
	adminWrong := []wrongScopeCase{
		{"invoke scope", []string{"gateway:invoke"}},
		{"near-miss scope", []string{"gateway:admin:all"}},
		{"no scopes", nil},
	}

	routes := []struct {
		route  negativeAuthRoute
		tokens []wrongScopeCase
	}{
		{
			negativeAuthRoute{"invocation", http.MethodPost, "/v1/chat/completions", `{"model":"m","messages":[]}`},
			invokeWrong,
		},
		{
			negativeAuthRoute{"models", http.MethodGet, "/v1/models", ""},
			invokeWrong,
		},
		{
			negativeAuthRoute{"admin read", http.MethodGet, "/admin/tools", ""},
			adminWrong,
		},
		{
			negativeAuthRoute{"admin write", http.MethodPost, "/admin/tools", `{"name":"injected","kind":"http","risk":"low","allowed":true}`},
			adminWrong,
		},
	}

	for _, rt := range routes {
		for _, tokenCase := range rt.tokens {
			t.Run(rt.route.name+"/"+tokenCase.name, func(t *testing.T) {
				gw := &stubGateway{}
				reg := registryWithSecretTool(t)
				mux := buildMux(gw, reg, protectedConfig())
				token := scopedToken(t, protectedSecret, tokenCase.scopes)

				rr := serveWithToken(mux, rt.route.method, rt.route.target, token, rt.route.body)
				if rr.Code != http.StatusForbidden {
					t.Errorf("%s %s with scopes %v = %d %q, want 403",
						rt.route.method, rt.route.target, tokenCase.scopes, rr.Code, rr.Body.String())
				}
				assertNegativeAuthNoSideEffects(t, gw, reg, rr.Body.String())
			})
		}
	}
}

// TestNegativeAuthMatrixHealthzStaysPublic verifies /healthz is reachable with
// no credential and with bad credentials even when every other route is
// protected, and that it never reaches the inference gateway.
func TestNegativeAuthMatrixHealthzStaysPublic(t *testing.T) {
	now := time.Now()
	expired := signClaims(t, protectedSecret, func(c *auth.Claims) {
		c.Scopes = []string{"gateway:invoke"}
		c.Expires = now.Add(-time.Minute).Unix()
	})

	requests := []struct {
		name   string
		target string
		header string
	}{
		{"no credentials", "/healthz", ""},
		{"query string", "/healthz?ping=1", ""},
		{"malformed bearer", "/healthz", "Bearer garbage"},
		{"expired token", "/healthz", "Bearer " + expired},
		{"wrong secret", "/healthz", "Bearer " + scopedToken(t, "wrong-secret", []string{"gateway:invoke"})},
		{"wrong scope", "/healthz", "Bearer " + scopedToken(t, protectedSecret, []string{"gateway:admin"})},
	}

	for _, tc := range requests {
		t.Run(tc.name, func(t *testing.T) {
			gw := &stubGateway{}
			reg := registryWithSecretTool(t)
			mux := buildMux(gw, reg, protectedConfig())

			rr := serveRequest(mux, http.MethodGet, tc.target, tc.header, "")
			if rr.Code != http.StatusOK || strings.TrimSpace(rr.Body.String()) != "ok" {
				t.Errorf("GET %s = %d %q, want 200 \"ok\"", tc.target, rr.Code, rr.Body.String())
			}
			if gw.reached {
				t.Errorf("GET %s reached the inference gateway", tc.target)
			}
			if len(reg.List()) != 1 {
				t.Errorf("GET %s changed the registry: %v", tc.target, reg.List())
			}
		})
	}
}

// TestNegativeAuthMatrixProtectedStartupFailsClosed exercises the real main()
// in a subprocess: protected startup with a missing or invalid secret must exit
// nonzero during config load rather than starting a listener.
func TestNegativeAuthMatrixProtectedStartupFailsClosed(t *testing.T) {
	if os.Getenv("OSP_TEST_RUN_MAIN") == "1" {
		main()
		return
	}

	cases := []struct {
		name string
		env  []string
	}{
		{"require_auth true missing secret", []string{"OSP_REQUIRE_AUTH=true"}},
		{"require_auth true empty secret", []string{"OSP_REQUIRE_AUTH=true", "OSP_AUTH_SECRET="}},
		{"require_auth true whitespace secret", []string{"OSP_REQUIRE_AUTH=true", "OSP_AUTH_SECRET=   "}},
		{"whitespace secret without require_auth", []string{"OSP_AUTH_SECRET=   "}},
		{"invalid require_auth value", []string{"OSP_REQUIRE_AUTH=not-a-bool"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNegativeAuthMatrixProtectedStartupFailsClosed$")
			cmd.Env = append(startupTestEnv(), append([]string{"OSP_TEST_RUN_MAIN=1"}, tc.env...)...)
			out, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("startup subprocess timed out: %v\n%s", ctx.Err(), out)
			}
			if err == nil {
				t.Fatalf("protected startup unexpectedly succeeded with %v; output:\n%s", tc.env, out)
			}
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) && exitErr.ExitCode() == 0 {
				t.Fatalf("protected startup exit code = 0, want nonzero; output:\n%s", out)
			}
			if !strings.Contains(string(out), "load config") {
				t.Errorf("startup failure was not a config load error; output:\n%s", out)
			}
			if strings.Contains(string(out), "listening") {
				t.Errorf("startup reached the listener despite invalid auth config; output:\n%s", out)
			}
		})
	}
}

// TestNegativeAuthMatrixExplicitOfflineBehavior pins the two sides of the
// offline boundary: the documented no-auth config stays an explicit
// passthrough, while a configured secret alone (even with require_auth=false)
// turns protection on rather than silently falling back to offline.
func TestNegativeAuthMatrixExplicitOfflineBehavior(t *testing.T) {
	t.Run("no auth config is explicit offline passthrough", func(t *testing.T) {
		cfg := offlineConfig()
		if cfg.RequireAuth || cfg.AuthSecret != "" {
			t.Fatalf("offlineConfig enabled auth unexpectedly: %+v", cfg)
		}
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, cfg)

		rr := serveRequest(mux, http.MethodGet, "/healthz", "", "")
		if rr.Code != http.StatusOK || strings.TrimSpace(rr.Body.String()) != "ok" {
			t.Errorf("GET /healthz = %d %q, want 200 \"ok\"", rr.Code, rr.Body.String())
		}

		rr = serveWithToken(mux, http.MethodGet, "/v1/models", "", "")
		assertEmptyModelsResponse(t, rr)
		assertNoRegistryDisclosure(t, rr.Body.String())
		if gw.reached {
			t.Errorf("GET /v1/models in offline mode reached the inference gateway")
		}

		rr = serveWithToken(mux, http.MethodPost, "/v1/chat/completions", "", `{"model":"m","messages":[]}`)
		if rr.Code != http.StatusOK || !gw.reached {
			t.Errorf("POST /v1/chat/completions in offline mode = %d (reached=%v), want 200 via gateway", rr.Code, gw.reached)
		}
		if len(reg.List()) != 1 {
			t.Errorf("offline invocation changed the registry: %v", reg.List())
		}

		gw.reached = false
		rr = serveWithToken(mux, http.MethodGet, "/admin/tools", "", "")
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "internal-payments") {
			t.Errorf("GET /admin/tools in offline mode = %d %q, want 200 with registry", rr.Code, rr.Body.String())
		}
		if gw.reached {
			t.Errorf("GET /admin/tools in offline mode reached the inference gateway")
		}
	})

	t.Run("secret alone enables protection without require_auth", func(t *testing.T) {
		cfg := offlineConfig()
		cfg.AuthSecret = protectedSecret
		cfg.AuthIssuer = protectedIssuer
		cfg.AuthAudience = protectedAudience

		for _, route := range negativeAuthRoutes() {
			t.Run(route.name, func(t *testing.T) {
				gw := &stubGateway{}
				reg := registryWithSecretTool(t)
				mux := buildMux(gw, reg, cfg)

				rr := serveWithToken(mux, route.method, route.target, "", route.body)
				if rr.Code != http.StatusUnauthorized {
					t.Errorf("%s %s without credentials = %d %q, want 401", route.method, route.target, rr.Code, rr.Body.String())
				}
				assertNegativeAuthNoSideEffects(t, gw, reg, rr.Body.String())
			})
		}
	})
}

// TestNegativeAuthMatrixPathVariantsExact keeps only the path variants that add
// signal over the existing weak (non-2xx) check: protected spellings must still
// be exact 401, while non-canonical spellings must be redirected/not-routed
// without ever reaching a handler or mutating the registry.
func TestNegativeAuthMatrixPathVariantsExact(t *testing.T) {
	adminWriteBody := `{"name":"injected","kind":"http","risk":"low","allowed":true}`
	variants := []struct {
		name   string
		method string
		target string
		body   string
		want   int
	}{
		{"models query string", http.MethodGet, "/v1/models?x=1", "", http.StatusUnauthorized},
		{"models trailing slash", http.MethodGet, "/v1/models/", "", http.StatusUnauthorized},
		{"invocation query string", http.MethodPost, "/v1/chat/completions?stream=true", `{"model":"m"}`, http.StatusUnauthorized},
		{"invocation other path", http.MethodGet, "/v1/embeddings?x=1", "", http.StatusUnauthorized},
		{"admin query string", http.MethodGet, "/admin/tools?x=1", "", http.StatusUnauthorized},
		{"admin double slash", http.MethodGet, "/admin//tools", "", http.StatusTemporaryRedirect},
		{"v1 traversal to admin", http.MethodGet, "/v1/../admin/tools", "", http.StatusTemporaryRedirect},
		{"admin write double slash", http.MethodPost, "/admin//tools", adminWriteBody, http.StatusTemporaryRedirect},
		{"admin encoded slash", http.MethodGet, "/admin/tools%2F", "", http.StatusNotFound},
	}

	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			gw := &stubGateway{}
			reg := registryWithSecretTool(t)
			mux := buildMux(gw, reg, protectedConfig())

			rr := serveRequest(mux, tc.method, tc.target, "", tc.body)
			t.Logf("%s %s -> %d %q", tc.method, tc.target, rr.Code, rr.Body.String())
			if rr.Code != tc.want {
				t.Errorf("%s %s = %d %q, want %d", tc.method, tc.target, rr.Code, rr.Body.String(), tc.want)
			}
			assertNegativeAuthNoSideEffects(t, gw, reg, rr.Body.String())
		})
	}
}
