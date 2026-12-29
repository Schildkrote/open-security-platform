// Copyright 2026 open-security-platform Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schildkrote/open-ai-gateway/internal/config"
	"github.com/Schildkrote/platform/auth"
)

const (
	protectedSecret   = "gateway-test-secret"
	protectedIssuer   = "https://issuer.example.test"
	protectedAudience = "open-ai-gateway-test"
)

func protectedConfig() config.Config {
	cfg := config.Default()
	cfg.RequireAuth = true
	cfg.AuthSecret = protectedSecret
	cfg.AuthIssuer = protectedIssuer
	cfg.AuthAudience = protectedAudience
	return cfg
}

func signClaims(t *testing.T, secret string, mutate func(*auth.Claims)) string {
	t.Helper()
	now := time.Now()
	claims := auth.Claims{
		Subject:  "test-subject",
		Issuer:   protectedIssuer,
		Audience: protectedAudience,
		IssuedAt: now.Unix(),
		Expires:  now.Add(time.Hour).Unix(),
	}
	if mutate != nil {
		mutate(&claims)
	}
	token, err := auth.Sign(claims, secret)
	if err != nil {
		t.Fatalf("sign claims: %v", err)
	}
	return token
}

func scopedToken(t *testing.T, secret string, scopes []string) string {
	t.Helper()
	return signClaims(t, secret, func(c *auth.Claims) {
		c.Scopes = scopes
	})
}

func rawJWT(t *testing.T, header, payload any, secret string) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func serveRequest(mux http.Handler, method, target, authHeader, body string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func serveWithToken(mux http.Handler, method, target, token, body string) *httptest.ResponseRecorder {
	header := ""
	if token != "" {
		header = "Bearer " + token
	}
	return serveRequest(mux, method, target, header, body)
}

func assertNoRegistryDisclosure(t *testing.T, body string) {
	t.Helper()
	for _, forbidden := range []string{
		"internal-payments",
		"payments.internal.example.corp",
		"/admin/refund",
		"payments:write",
		"refunds money",
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("registry disclosure: response leaked %q: %s", forbidden, body)
		}
	}
}

func assertEmptyModelsResponse(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /v1/models = %d %s, want 200", rr.Code, rr.Body.String())
	}
	var body struct {
		Object string `json:"object"`
		Data   []any  `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not valid JSON: %v (%s)", err, rr.Body.String())
	}
	if body.Object != "list" || body.Data == nil || len(body.Data) != 0 {
		t.Errorf("unexpected models response: %s", rr.Body.String())
	}
}

func TestProtectedRoutesRejectMissingAndMalformedCredentials(t *testing.T) {
	routes := []struct {
		name   string
		method string
		target string
		body   string
	}{
		{"models get", http.MethodGet, "/v1/models", ""},
		{"models head", http.MethodHead, "/v1/models", ""},
		{"models post before method check", http.MethodPost, "/v1/models", `{}`},
		{"models delete before method check", http.MethodDelete, "/v1/models", ""},
		{"invoke post", http.MethodPost, "/v1/chat/completions", `{"model":"m","messages":[]}`},
		{"invoke options", http.MethodOptions, "/v1/chat/completions", ""},
		{"invoke other path", http.MethodGet, "/v1/embeddings", ""},
		{"v1 root", http.MethodGet, "/v1/", ""},
		{"admin get", http.MethodGet, "/admin/tools", ""},
		{"admin post", http.MethodPost, "/admin/tools", `{"name":"injected","kind":"http","risk":"low","allowed":true}`},
		{"admin delete before method check", http.MethodDelete, "/admin/tools", ""},
	}

	for _, tc := range routes {
		t.Run(tc.name, func(t *testing.T) {
			gw := &stubGateway{}
			reg := registryWithSecretTool(t)
			mux := buildMux(gw, reg, protectedConfig())

			rr := serveWithToken(mux, tc.method, tc.target, "", tc.body)
			if rr.Code != http.StatusUnauthorized {
				t.Errorf("%s %s without credentials = %d %q, want 401", tc.method, tc.target, rr.Code, rr.Body.String())
			}
			if gw.reached {
				t.Errorf("%s %s reached the gateway without credentials", tc.method, tc.target)
			}
			if _, ok := reg.Get("injected"); ok {
				t.Errorf("%s %s mutated the tool registry without credentials", tc.method, tc.target)
			}
			if len(reg.List()) != 1 {
				t.Errorf("registry changed without credentials: %v", reg.List())
			}
			assertNoRegistryDisclosure(t, rr.Body.String())
		})
	}

	valid := scopedToken(t, protectedSecret, []string{"gateway:invoke"})
	malformedHeaders := []struct {
		name   string
		header string
	}{
		{"no scheme", "not-a-bearer-token"},
		{"wrong scheme", "Basic dXNlcjpwYXNz"},
		{"token scheme", "Token " + valid},
		{"bearer no token", "Bearer"},
		{"bearer empty token", "Bearer "},
		{"bearer whitespace token", "Bearer    "},
		{"bearer tab separator", "Bearer\t" + valid},
		{"two segments", "Bearer a.b"},
		{"empty segments", "Bearer .."},
		{"four segments", "Bearer a.b.c.d"},
		{"garbage token", "Bearer definitely-not-a-jwt"},
		{"trailing garbage", "Bearer " + valid + " extra"},
	}
	for _, tc := range malformedHeaders {
		t.Run("malformed header "+tc.name, func(t *testing.T) {
			gw := &stubGateway{}
			reg := registryWithSecretTool(t)
			mux := buildMux(gw, reg, protectedConfig())

			for _, target := range []string{"/v1/models", "/admin/tools"} {
				rr := serveRequest(mux, http.MethodGet, target, tc.header, "")
				if rr.Code != http.StatusUnauthorized {
					t.Errorf("GET %s with Authorization %q = %d %q, want 401", target, tc.header, rr.Code, rr.Body.String())
				}
				assertNoRegistryDisclosure(t, rr.Body.String())
			}
			if gw.reached {
				t.Errorf("malformed Authorization header reached the gateway")
			}
			if len(reg.List()) != 1 {
				t.Errorf("malformed Authorization header mutated the registry: %v", reg.List())
			}
		})
	}
}

func TestProtectedRoutesRejectInvalidTokens(t *testing.T) {
	now := time.Now()
	hs256Header := map[string]any{"alg": "HS256", "typ": "JWT"}
	validPayload := func() map[string]any {
		return map[string]any{
			"sub":    "test-subject",
			"iss":    protectedIssuer,
			"aud":    protectedAudience,
			"scopes": []string{"gateway:invoke", "gateway:admin"},
			"iat":    now.Unix(),
			"exp":    now.Add(time.Hour).Unix(),
		}
	}

	cases := []struct {
		name  string
		token func(t *testing.T) string
	}{
		{
			"wrong secret",
			func(t *testing.T) string {
				return scopedToken(t, "wrong-secret", []string{"gateway:invoke", "gateway:admin"})
			},
		},
		{
			"expired",
			func(t *testing.T) string {
				return signClaims(t, protectedSecret, func(c *auth.Claims) {
					c.Scopes = []string{"gateway:invoke", "gateway:admin"}
					c.Expires = now.Add(-time.Minute).Unix()
				})
			},
		},
		{
			"missing exp",
			func(t *testing.T) string {
				return signClaims(t, protectedSecret, func(c *auth.Claims) {
					c.Scopes = []string{"gateway:invoke", "gateway:admin"}
					c.Expires = 0
				})
			},
		},
		{
			"negative exp",
			func(t *testing.T) string {
				return signClaims(t, protectedSecret, func(c *auth.Claims) {
					c.Scopes = []string{"gateway:invoke", "gateway:admin"}
					c.Expires = -1
				})
			},
		},
		{
			"wrong issuer",
			func(t *testing.T) string {
				return signClaims(t, protectedSecret, func(c *auth.Claims) {
					c.Scopes = []string{"gateway:invoke", "gateway:admin"}
					c.Issuer = "https://wrong-issuer.example.test"
				})
			},
		},
		{
			"wrong audience",
			func(t *testing.T) string {
				return signClaims(t, protectedSecret, func(c *auth.Claims) {
					c.Scopes = []string{"gateway:invoke", "gateway:admin"}
					c.Audience = "wrong-audience"
				})
			},
		},
		{
			"future nbf",
			func(t *testing.T) string {
				payload := validPayload()
				payload["nbf"] = now.Add(time.Hour).Unix()
				return rawJWT(t, hs256Header, payload, protectedSecret)
			},
		},
		{
			"audience wrong type",
			func(t *testing.T) string {
				payload := validPayload()
				payload["aud"] = 123
				return rawJWT(t, hs256Header, payload, protectedSecret)
			},
		},
		{
			"audience explicitly null",
			func(t *testing.T) string {
				payload := validPayload()
				payload["aud"] = nil
				return rawJWT(t, hs256Header, payload, protectedSecret)
			},
		},
		{
			"scopes wrong type",
			func(t *testing.T) string {
				payload := validPayload()
				payload["scopes"] = "gateway:invoke"
				return rawJWT(t, hs256Header, payload, protectedSecret)
			},
		},
		{
			"exp wrong type",
			func(t *testing.T) string {
				payload := validPayload()
				payload["exp"] = "never"
				return rawJWT(t, hs256Header, payload, protectedSecret)
			},
		},
		{
			"exp null",
			func(t *testing.T) string {
				payload := validPayload()
				payload["exp"] = nil
				return rawJWT(t, hs256Header, payload, protectedSecret)
			},
		},
		{
			"alg none",
			func(t *testing.T) string {
				return rawJWT(t, map[string]any{"alg": "none", "typ": "JWT"}, validPayload(), protectedSecret)
			},
		},
		{
			"alg none empty signature",
			func(t *testing.T) string {
				hb, _ := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
				pb, _ := json.Marshal(validPayload())
				return base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb) + "."
			},
		},
		{
			"alg HS384",
			func(t *testing.T) string {
				return rawJWT(t, map[string]any{"alg": "HS384", "typ": "JWT"}, validPayload(), protectedSecret)
			},
		},
		{
			"alg lowercase hs256",
			func(t *testing.T) string {
				return rawJWT(t, map[string]any{"alg": "hs256", "typ": "JWT"}, validPayload(), protectedSecret)
			},
		},
		{
			"two segments",
			func(t *testing.T) string { return "a.b" },
		},
		{
			"tampered payload",
			func(t *testing.T) string {
				token := scopedToken(t, protectedSecret, []string{"gateway:invoke"})
				parts := strings.Split(token, ".")
				if len(parts) != 3 {
					t.Fatalf("signed token did not have 3 segments: %q", token)
				}
				rawPayload, err := base64.RawURLEncoding.DecodeString(parts[1])
				if err != nil {
					t.Fatalf("decode payload: %v", err)
				}
				var payload map[string]any
				if err := json.Unmarshal(rawPayload, &payload); err != nil {
					t.Fatalf("unmarshal payload: %v", err)
				}
				payload["scopes"] = []string{"gateway:invoke", "gateway:admin"}
				tampered, err := json.Marshal(payload)
				if err != nil {
					t.Fatalf("marshal tampered payload: %v", err)
				}
				return parts[0] + "." + base64.RawURLEncoding.EncodeToString(tampered) + "." + parts[2]
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := tc.token(t)
			gw := &stubGateway{}
			reg := registryWithSecretTool(t)
			mux := buildMux(gw, reg, protectedConfig())

			rr := serveWithToken(mux, http.MethodGet, "/v1/models", token, "")
			if rr.Code != http.StatusUnauthorized {
				t.Errorf("GET /v1/models = %d %q, want 401", rr.Code, rr.Body.String())
			}
			assertNoRegistryDisclosure(t, rr.Body.String())

			rr = serveWithToken(mux, http.MethodGet, "/admin/tools", token, "")
			if rr.Code != http.StatusUnauthorized {
				t.Errorf("GET /admin/tools = %d %q, want 401", rr.Code, rr.Body.String())
			}
			assertNoRegistryDisclosure(t, rr.Body.String())

			rr = serveWithToken(mux, http.MethodPost, "/admin/tools", token,
				`{"name":"injected","kind":"http","risk":"low","allowed":true}`)
			if rr.Code != http.StatusUnauthorized {
				t.Errorf("POST /admin/tools = %d %q, want 401", rr.Code, rr.Body.String())
			}
			if _, ok := reg.Get("injected"); ok {
				t.Errorf("invalid token mutated the registry")
			}
			if len(reg.List()) != 1 {
				t.Errorf("invalid token changed the registry: %v", reg.List())
			}

			rr = serveWithToken(mux, http.MethodPost, "/v1/chat/completions", token, `{"model":"m"}`)
			if rr.Code != http.StatusUnauthorized {
				t.Errorf("POST /v1/chat/completions = %d %q, want 401", rr.Code, rr.Body.String())
			}
			if gw.reached {
				t.Errorf("invalid token reached the gateway")
			}
		})
	}
}

func TestProtectedRoutesEnforceScopes(t *testing.T) {
	t.Run("admin scope cannot invoke", func(t *testing.T) {
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, protectedConfig())
		token := scopedToken(t, protectedSecret, []string{"gateway:admin"})

		requests := []struct {
			method string
			target string
			body   string
		}{
			{http.MethodGet, "/v1/models", ""},
			{http.MethodGet, "/v1/models?x=1", ""},
			{http.MethodHead, "/v1/models", ""},
			{http.MethodPost, "/v1/models", "{}"},
			{http.MethodPost, "/v1/chat/completions", `{"model":"m","messages":[]}`},
		}
		for _, req := range requests {
			rr := serveWithToken(mux, req.method, req.target, token, req.body)
			if rr.Code != http.StatusForbidden {
				t.Errorf("%s %s with gateway:admin = %d %q, want 403", req.method, req.target, rr.Code, rr.Body.String())
			}
			if strings.Contains(rr.Body.String(), "list") || strings.Contains(rr.Body.String(), "stub") {
				t.Errorf("%s %s reached a handler with the wrong scope: %s", req.method, req.target, rr.Body.String())
			}
			assertNoRegistryDisclosure(t, rr.Body.String())
			if gw.reached {
				t.Errorf("%s %s reached the gateway with the wrong scope", req.method, req.target)
			}
		}
	})

	t.Run("invoke scope cannot administer", func(t *testing.T) {
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, protectedConfig())
		token := scopedToken(t, protectedSecret, []string{"gateway:invoke"})

		rr := serveWithToken(mux, http.MethodGet, "/admin/tools", token, "")
		if rr.Code != http.StatusForbidden {
			t.Errorf("GET /admin/tools with gateway:invoke = %d %q, want 403", rr.Code, rr.Body.String())
		}
		assertNoRegistryDisclosure(t, rr.Body.String())

		rr = serveWithToken(mux, http.MethodPost, "/admin/tools", token,
			`{"name":"injected","kind":"http","risk":"low","allowed":true}`)
		if rr.Code != http.StatusForbidden {
			t.Errorf("POST /admin/tools with gateway:invoke = %d %q, want 403", rr.Code, rr.Body.String())
		}
		if _, ok := reg.Get("injected"); ok {
			t.Errorf("wrong-scope POST mutated the registry")
		}
		if len(reg.List()) != 1 {
			t.Errorf("wrong-scope POST changed the registry: %v", reg.List())
		}

		rr = serveWithToken(mux, http.MethodDelete, "/admin/tools", token, "")
		if rr.Code != http.StatusForbidden {
			t.Errorf("DELETE /admin/tools with gateway:invoke = %d %q, want 403", rr.Code, rr.Body.String())
		}
		if gw.reached {
			t.Errorf("wrong-scope admin request reached the gateway")
		}
	})

	t.Run("missing scopes", func(t *testing.T) {
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, protectedConfig())
		token := signClaims(t, protectedSecret, nil)

		for _, target := range []string{"/v1/models", "/admin/tools"} {
			rr := serveWithToken(mux, http.MethodGet, target, token, "")
			if rr.Code != http.StatusForbidden {
				t.Errorf("GET %s without scopes = %d %q, want 403", target, rr.Code, rr.Body.String())
			}
			assertNoRegistryDisclosure(t, rr.Body.String())
		}
		rr := serveWithToken(mux, http.MethodPost, "/v1/chat/completions", token, `{"model":"m"}`)
		if rr.Code != http.StatusForbidden {
			t.Errorf("POST /v1/chat/completions without scopes = %d %q, want 403", rr.Code, rr.Body.String())
		}
		if gw.reached {
			t.Errorf("scope-less token reached the gateway")
		}
	})

	t.Run("scope matching is exact", func(t *testing.T) {
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, protectedConfig())
		token := scopedToken(t, protectedSecret, []string{
			"gateway:invoke:read",
			"gateway:admin:all",
			"Gateway:invoke",
			"gateway:invok",
		})

		rr := serveWithToken(mux, http.MethodGet, "/v1/models", token, "")
		if rr.Code != http.StatusForbidden {
			t.Errorf("GET /v1/models with near-miss scopes = %d %q, want 403", rr.Code, rr.Body.String())
		}
		rr = serveWithToken(mux, http.MethodGet, "/admin/tools", token, "")
		if rr.Code != http.StatusForbidden {
			t.Errorf("GET /admin/tools with near-miss scopes = %d %q, want 403", rr.Code, rr.Body.String())
		}
		assertNoRegistryDisclosure(t, rr.Body.String())
		if gw.reached {
			t.Errorf("near-miss scope token reached the gateway")
		}
	})

	t.Run("roles are not scopes", func(t *testing.T) {
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, protectedConfig())
		token := signClaims(t, protectedSecret, func(c *auth.Claims) {
			c.Roles = []string{"gateway:invoke", "gateway:admin"}
		})

		for _, target := range []string{"/v1/models", "/admin/tools"} {
			rr := serveWithToken(mux, http.MethodGet, target, token, "")
			if rr.Code != http.StatusForbidden {
				t.Errorf("GET %s with scopes supplied only as roles = %d %q, want 403", target, rr.Code, rr.Body.String())
			}
			assertNoRegistryDisclosure(t, rr.Body.String())
		}
		if gw.reached {
			t.Errorf("role-only token reached the gateway")
		}
	})
}

func TestProtectedRoutesAcceptValidScopedTokens(t *testing.T) {
	t.Run("gateway:invoke reaches invocation routes", func(t *testing.T) {
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, protectedConfig())
		token := scopedToken(t, protectedSecret, []string{"gateway:invoke"})

		rr := serveWithToken(mux, http.MethodGet, "/v1/models", token, "")
		assertEmptyModelsResponse(t, rr)
		assertNoRegistryDisclosure(t, rr.Body.String())
		if gw.reached {
			t.Errorf("GET /v1/models reached the gateway")
		}

		rr = serveWithToken(mux, http.MethodHead, "/v1/models", token, "")
		if rr.Code != http.StatusOK {
			t.Errorf("HEAD /v1/models = %d, want 200", rr.Code)
		}

		rr = serveWithToken(mux, http.MethodPost, "/v1/models", token, "{}")
		if rr.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST /v1/models with gateway:invoke = %d, want 405", rr.Code)
		}
		if gw.reached {
			t.Errorf("POST /v1/models reached the gateway")
		}

		rr = serveWithToken(mux, http.MethodPost, "/v1/chat/completions", token, `{"model":"m","messages":[]}`)
		if rr.Code != http.StatusOK || !gw.reached {
			t.Errorf("POST /v1/chat/completions = %d (reached=%v), want 200 via gateway", rr.Code, gw.reached)
		}
		if !strings.Contains(rr.Body.String(), `"stub":"gateway"`) {
			t.Errorf("unexpected gateway response: %s", rr.Body.String())
		}

		gw.reached = false
		rr = serveWithToken(mux, http.MethodGet, "/v1/embeddings", token, "")
		if rr.Code != http.StatusOK || !gw.reached {
			t.Errorf("GET /v1/embeddings = %d (reached=%v), want 200 via gateway", rr.Code, gw.reached)
		}
		if len(reg.List()) != 1 {
			t.Errorf("invocation routes changed the tool registry: %v", reg.List())
		}
	})

	t.Run("gateway:admin reaches admin routes", func(t *testing.T) {
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, protectedConfig())
		token := scopedToken(t, protectedSecret, []string{"gateway:admin"})

		rr := serveWithToken(mux, http.MethodGet, "/admin/tools", token, "")
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "internal-payments") {
			t.Errorf("GET /admin/tools = %d %q, want 200 with registry", rr.Code, rr.Body.String())
		}
		if gw.reached {
			t.Errorf("GET /admin/tools reached the gateway")
		}

		rr = serveWithToken(mux, http.MethodPost, "/admin/tools", token,
			`{"name":"approved-tool","kind":"mcp","risk":"low","allowed":true,"description":"new tool"}`)
		if rr.Code != http.StatusCreated {
			t.Errorf("POST /admin/tools = %d %q, want 201", rr.Code, rr.Body.String())
		}
		tool, ok := reg.Get("approved-tool")
		if !ok {
			t.Fatalf("admin-scoped POST did not register the tool; registry: %v", reg.List())
		}
		if tool.Kind != "mcp" || tool.Description != "new tool" || !tool.Allowed {
			t.Errorf("registered tool not persisted as submitted: %+v", tool)
		}
		if len(reg.List()) != 2 {
			t.Errorf("registry size = %d, want 2: %v", len(reg.List()), reg.List())
		}

		rr = serveWithToken(mux, http.MethodGet, "/admin/tools", token, "")
		if !strings.Contains(rr.Body.String(), "approved-tool") || !strings.Contains(rr.Body.String(), "internal-payments") {
			t.Errorf("GET /admin/tools after POST = %d %q, want both tools", rr.Code, rr.Body.String())
		}

		rr = serveWithToken(mux, http.MethodDelete, "/admin/tools", token, "")
		if rr.Code != http.StatusMethodNotAllowed {
			t.Errorf("DELETE /admin/tools with gateway:admin = %d, want 405", rr.Code)
		}
		if gw.reached {
			t.Errorf("admin routes reached the gateway")
		}
	})

	t.Run("combined and extra scopes reach every intended route", func(t *testing.T) {
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, protectedConfig())
		token := scopedToken(t, protectedSecret, []string{"gateway:invoke", "gateway:admin", "extra:scope"})

		rr := serveWithToken(mux, http.MethodGet, "/v1/models", token, "")
		assertEmptyModelsResponse(t, rr)
		if gw.reached {
			t.Errorf("GET /v1/models reached the gateway")
		}

		rr = serveWithToken(mux, http.MethodGet, "/admin/tools", token, "")
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "internal-payments") {
			t.Errorf("GET /admin/tools = %d %q, want 200 with registry", rr.Code, rr.Body.String())
		}
		if gw.reached {
			t.Errorf("admin route reached the gateway")
		}

		rr = serveWithToken(mux, http.MethodPost, "/v1/chat/completions", token, `{"model":"m"}`)
		if rr.Code != http.StatusOK || !gw.reached {
			t.Errorf("POST /v1/chat/completions = %d (reached=%v), want 200 via gateway", rr.Code, gw.reached)
		}
	})
}

func TestProtectedRoutesPreventBypass(t *testing.T) {
	gw := &stubGateway{}
	reg := registryWithSecretTool(t)
	mux := buildMux(gw, reg, protectedConfig())

	t.Run("unauthenticated path variants", func(t *testing.T) {
		paths := []string{
			"/v1/models",
			"/v1/models?x=1",
			"/v1/models/",
			"/v1//models",
			"/v1/./models",
			"/v1/models/..",
			"/v1/models/../chat/completions",
			"/v1/chat/completions",
			"/v1/chat/completions?stream=true",
			"/v1/chat/completions/",
			"/v1/embeddings?x=1",
			"/v1/",
			"/v1",
			"/v1/models%2F",
			"/v1%2Fmodels",
			"/v1%2fchat%2fcompletions",
			"/v1/../admin/tools",
			"/admin/tools",
			"/admin/tools?x=1",
			"/admin/tools/",
			"/admin//tools",
			"/admin/./tools",
			"/admin/tools/../tools",
			"/admin/tools%2F",
			"/admin/tools%2f",
		}
		for _, target := range paths {
			gw.reached = false
			rr := serveWithToken(mux, http.MethodGet, target, "", "")
			if rr.Code >= 200 && rr.Code < 300 {
				t.Errorf("unauthenticated GET %s bypassed auth with status %d", target, rr.Code)
			}
			assertNoRegistryDisclosure(t, rr.Body.String())
			if gw.reached {
				t.Errorf("unauthenticated GET %s reached the gateway", target)
			}
		}
	})

	t.Run("query credentials are not accepted", func(t *testing.T) {
		invoke := scopedToken(t, protectedSecret, []string{"gateway:invoke"})
		admin := scopedToken(t, protectedSecret, []string{"gateway:admin"})
		for _, target := range []string{
			"/v1/models?access_token=" + invoke,
			"/v1/models?token=" + invoke,
			"/admin/tools?access_token=" + admin,
			"/admin/tools?token=" + admin,
		} {
			rr := serveWithToken(mux, http.MethodGet, target, "", "")
			if rr.Code != http.StatusUnauthorized {
				t.Errorf("GET %s without Authorization = %d, want 401", target, rr.Code)
			}
			assertNoRegistryDisclosure(t, rr.Body.String())
		}
		if gw.reached {
			t.Errorf("query credential reached the gateway")
		}
	})

	t.Run("unauthenticated admin mutation variants", func(t *testing.T) {
		methods := []string{http.MethodPost, http.MethodPut}
		targets := []string{
			"/admin/tools",
			"/admin/tools?x=1",
			"/admin/tools/",
			"/admin/tools//",
			"/admin//tools",
			"/admin/./tools",
			"/admin/tools/../tools",
			"/v1/../admin/tools",
			"/admin/tools%2F",
			"/admin/tools%2f",
			"/v1/models/../admin/tools",
		}
		for _, method := range methods {
			for _, target := range targets {
				gw.reached = false
				rr := serveWithToken(mux, method, target, "",
					`{"name":"injected","kind":"http","risk":"low","allowed":true}`)
				if rr.Code >= 200 && rr.Code < 300 {
					t.Errorf("unauthenticated %s %s bypassed auth with status %d", method, target, rr.Code)
				}
				assertNoRegistryDisclosure(t, rr.Body.String())
				if _, ok := reg.Get("injected"); ok {
					t.Fatalf("unauthenticated %s %s mutated the registry", method, target)
				}
				if len(reg.List()) != 1 {
					t.Fatalf("unauthenticated %s %s changed the registry: %v", method, target, reg.List())
				}
				if gw.reached {
					t.Errorf("unauthenticated %s %s reached the gateway", method, target)
				}
			}
		}
	})
}

func TestHealthzIsPublicInProtectedMode(t *testing.T) {
	requests := []struct {
		name   string
		target string
		header string
	}{
		{"no credentials", "/healthz", ""},
		{"query string", "/healthz?ping=1", ""},
		{"malformed bearer", "/healthz", "Bearer garbage"},
		{"wrong scheme", "/healthz", "Basic abc"},
		{"empty bearer", "/healthz", "Bearer "},
	}
	for _, tc := range requests {
		t.Run(tc.name, func(t *testing.T) {
			gw := &stubGateway{}
			mux := buildMux(gw, registryWithSecretTool(t), protectedConfig())
			rr := serveRequest(mux, http.MethodGet, tc.target, tc.header, "")
			if rr.Code != http.StatusOK || strings.TrimSpace(rr.Body.String()) != "ok" {
				t.Errorf("GET %s = %d %q, want 200 \"ok\"", tc.target, rr.Code, rr.Body.String())
			}
			if gw.reached {
				t.Errorf("GET %s reached the gateway", tc.target)
			}
		})
	}

	t.Run("health stays public when auth is misconfigured", func(t *testing.T) {
		cfg := protectedConfig()
		cfg.AuthSecret = ""
		mux := buildMux(&stubGateway{}, registryWithSecretTool(t), cfg)
		rr := serveRequest(mux, http.MethodGet, "/healthz", "", "")
		if rr.Code != http.StatusOK || strings.TrimSpace(rr.Body.String()) != "ok" {
			t.Errorf("GET /healthz = %d %q, want 200 \"ok\"", rr.Code, rr.Body.String())
		}
	})
}

func TestIssuerAndAudienceValidation(t *testing.T) {
	t.Run("matching configured issuer and audience", func(t *testing.T) {
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, protectedConfig())
		token := scopedToken(t, protectedSecret, []string{"gateway:invoke"})
		rr := serveWithToken(mux, http.MethodGet, "/v1/models", token, "")
		assertEmptyModelsResponse(t, rr)
		if gw.reached {
			t.Errorf("GET /v1/models reached the gateway")
		}
	})

	t.Run("audience array containing configured audience", func(t *testing.T) {
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, protectedConfig())
		payload := map[string]any{
			"sub":    "test-subject",
			"iss":    protectedIssuer,
			"aud":    []string{"other-client", protectedAudience},
			"scopes": []string{"gateway:invoke"},
			"iat":    time.Now().Unix(),
			"exp":    time.Now().Add(time.Hour).Unix(),
		}
		token := rawJWT(t, map[string]any{"alg": "HS256", "typ": "JWT"}, payload, protectedSecret)
		rr := serveWithToken(mux, http.MethodGet, "/v1/models", token, "")
		assertEmptyModelsResponse(t, rr)
		if gw.reached {
			t.Errorf("GET /v1/models reached the gateway")
		}
	})

	t.Run("issuer only", func(t *testing.T) {
		cfg := protectedConfig()
		cfg.AuthAudience = ""
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, cfg)

		withAudience := signClaims(t, protectedSecret, func(c *auth.Claims) {
			c.Scopes = []string{"gateway:invoke"}
			c.Audience = "unrelated"
		})
		rr := serveWithToken(mux, http.MethodGet, "/v1/models", withAudience, "")
		assertEmptyModelsResponse(t, rr)

		withoutAudience := signClaims(t, protectedSecret, func(c *auth.Claims) {
			c.Scopes = []string{"gateway:invoke"}
			c.Audience = ""
		})
		rr = serveWithToken(mux, http.MethodGet, "/v1/models", withoutAudience, "")
		assertEmptyModelsResponse(t, rr)

		wrongIssuer := signClaims(t, protectedSecret, func(c *auth.Claims) {
			c.Scopes = []string{"gateway:invoke"}
			c.Issuer = "https://wrong-issuer.example.test"
		})
		rr = serveWithToken(mux, http.MethodGet, "/v1/models", wrongIssuer, "")
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("wrong issuer = %d, want 401", rr.Code)
		}
		if gw.reached {
			t.Errorf("GET /v1/models reached the gateway")
		}
	})

	t.Run("audience only", func(t *testing.T) {
		cfg := protectedConfig()
		cfg.AuthIssuer = ""
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, cfg)

		token := signClaims(t, protectedSecret, func(c *auth.Claims) {
			c.Scopes = []string{"gateway:invoke"}
			c.Issuer = "any-issuer"
		})
		rr := serveWithToken(mux, http.MethodGet, "/v1/models", token, "")
		assertEmptyModelsResponse(t, rr)

		wrongAudience := signClaims(t, protectedSecret, func(c *auth.Claims) {
			c.Scopes = []string{"gateway:invoke"}
			c.Audience = "wrong-audience"
		})
		rr = serveWithToken(mux, http.MethodGet, "/v1/models", wrongAudience, "")
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("wrong audience = %d, want 401", rr.Code)
		}

		missingAudience := signClaims(t, protectedSecret, func(c *auth.Claims) {
			c.Scopes = []string{"gateway:invoke"}
			c.Audience = ""
		})
		rr = serveWithToken(mux, http.MethodGet, "/v1/models", missingAudience, "")
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("missing audience = %d, want 401", rr.Code)
		}
		if gw.reached {
			t.Errorf("GET /v1/models reached the gateway")
		}
	})

	t.Run("neither configured ignores both claims", func(t *testing.T) {
		cfg := protectedConfig()
		cfg.AuthIssuer = ""
		cfg.AuthAudience = ""
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, cfg)

		token := signClaims(t, protectedSecret, func(c *auth.Claims) {
			c.Scopes = []string{"gateway:invoke"}
			c.Issuer = "any-issuer"
			c.Audience = "any-audience"
		})
		rr := serveWithToken(mux, http.MethodGet, "/v1/models", token, "")
		assertEmptyModelsResponse(t, rr)

		noClaims := signClaims(t, protectedSecret, func(c *auth.Claims) {
			c.Scopes = []string{"gateway:invoke"}
			c.Issuer = ""
			c.Audience = ""
		})
		rr = serveWithToken(mux, http.MethodGet, "/v1/models", noClaims, "")
		assertEmptyModelsResponse(t, rr)
		if gw.reached {
			t.Errorf("GET /v1/models reached the gateway")
		}
	})

	t.Run("configured values are trimmed", func(t *testing.T) {
		cfg := protectedConfig()
		cfg.AuthIssuer = "  " + protectedIssuer + "  "
		cfg.AuthAudience = "  " + protectedAudience + "  "
		gw := &stubGateway{}
		reg := registryWithSecretTool(t)
		mux := buildMux(gw, reg, cfg)
		token := scopedToken(t, protectedSecret, []string{"gateway:invoke"})
		rr := serveWithToken(mux, http.MethodGet, "/v1/models", token, "")
		assertEmptyModelsResponse(t, rr)
	})
}

func TestMuxFailsClosedOnMisconfiguredAuth(t *testing.T) {
	routes := []struct {
		name   string
		method string
		target string
		body   string
	}{
		{"models", http.MethodGet, "/v1/models", ""},
		{"invoke", http.MethodPost, "/v1/chat/completions", `{"model":"m"}`},
		{"admin get", http.MethodGet, "/admin/tools", ""},
		{"admin post", http.MethodPost, "/admin/tools", `{"name":"injected","kind":"http","risk":"low","allowed":true}`},
	}
	configs := []struct {
		name string
		cfg  config.Config
	}{
		{
			"require_auth without secret",
			func() config.Config {
				cfg := protectedConfig()
				cfg.AuthSecret = ""
				return cfg
			}(),
		},
		{
			"whitespace-only secret",
			func() config.Config {
				cfg := config.Default()
				cfg.AuthSecret = "   "
				return cfg
			}(),
		},
	}
	for _, cc := range configs {
		t.Run(cc.name, func(t *testing.T) {
			for _, tc := range routes {
				gw := &stubGateway{}
				reg := registryWithSecretTool(t)
				mux := buildMux(gw, reg, cc.cfg)
				rr := serveWithToken(mux, tc.method, tc.target, "", tc.body)
				if rr.Code != http.StatusInternalServerError {
					t.Errorf("%s %s with misconfigured auth = %d %q, want 500", tc.method, tc.target, rr.Code, rr.Body.String())
				}
				if !strings.Contains(rr.Body.String(), "auth misconfigured") {
					t.Errorf("%s %s body = %q, want auth misconfigured", tc.method, tc.target, rr.Body.String())
				}
				assertNoRegistryDisclosure(t, rr.Body.String())
				if gw.reached {
					t.Errorf("%s %s reached the gateway with misconfigured auth", tc.method, tc.target)
				}
				if _, ok := reg.Get("injected"); ok {
					t.Errorf("%s %s mutated the registry with misconfigured auth", tc.method, tc.target)
				}
				if len(reg.List()) != 1 {
					t.Errorf("misconfigured auth changed the registry: %v", reg.List())
				}
			}
		})
	}
}

func TestStartupFailsClosedOnInvalidAuthConfiguration(t *testing.T) {
	if os.Getenv("OSP_TEST_RUN_MAIN") == "1" {
		main()
		return
	}

	cases := []struct {
		name string
		env  []string
	}{
		{
			"require_auth true without secret",
			[]string{"OSP_REQUIRE_AUTH=true"},
		},
		{
			"require_auth true with whitespace secret",
			[]string{"OSP_REQUIRE_AUTH=true", "OSP_AUTH_SECRET=   "},
		},
		{
			"invalid require_auth env value",
			[]string{"OSP_REQUIRE_AUTH=not-a-bool"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStartupFailsClosedOnInvalidAuthConfiguration$")
			cmd.Env = append(startupTestEnv(), append([]string{"OSP_TEST_RUN_MAIN=1"}, tc.env...)...)
			out, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("startup subprocess timed out: %v\n%s", ctx.Err(), out)
			}
			if err == nil {
				t.Fatalf("startup unexpectedly succeeded with %v; output:\n%s", tc.env, out)
			}
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) && exitErr.ExitCode() == 0 {
				t.Fatalf("startup exit code = 0, want nonzero; output:\n%s", out)
			}
			if !strings.Contains(string(out), "load config") {
				t.Errorf("startup failure was not a config load error; output:\n%s", out)
			}
		})
	}
}

func startupTestEnv() []string {
	blocked := map[string]bool{
		"OSP_REQUIRE_AUTH":  true,
		"OSP_AUTH_SECRET":   true,
		"OSP_AUTH_ISSUER":   true,
		"OSP_AUTH_AUDIENCE": true,
		"OSP_TEST_RUN_MAIN": true,
	}
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if blocked[key] {
			continue
		}
		env = append(env, kv)
	}
	return env
}

var authEnvKeys = []string{
	"OSP_REQUIRE_AUTH",
	"OSP_AUTH_SECRET",
	"OSP_AUTH_ISSUER",
	"OSP_AUTH_AUDIENCE",
}

func isolateAuthEnv(t *testing.T) {
	t.Helper()
	for _, key := range authEnvKeys {
		old, ok := os.LookupEnv(key)
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("unset %s: %v", key, err)
		}
		t.Cleanup(func() {
			if ok {
				_ = os.Setenv(key, old)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestConfigDefaultsAndFileLoading(t *testing.T) {
	cfg := config.Default()
	if cfg.RequireAuth {
		t.Errorf("Default().RequireAuth = true, want false")
	}
	if cfg.AuthSecret != "" || cfg.AuthIssuer != "" || cfg.AuthAudience != "" {
		t.Errorf("Default() auth fields must be empty, got secret=%q issuer=%q audience=%q",
			cfg.AuthSecret, cfg.AuthIssuer, cfg.AuthAudience)
	}
	if cfg.Listen != ":8080" || !cfg.UseMockUpstream || !cfg.RedactRequest || !cfg.RedactResponse || cfg.AuditFile != "audit.jsonl" {
		t.Errorf("Default() changed existing fields: %+v", cfg)
	}
	if cfg.Limits.RequestsPerMinute != 60 || cfg.Limits.BudgetTokens != 1_000_000 || cfg.Limits.PricePer1KTokens != 0.01 {
		t.Errorf("Default() limits changed: %+v", cfg.Limits)
	}

	isolateAuthEnv(t)

	path := writeConfig(t, `{
		"listen": ":9090",
		"use_mock_upstream": false,
		"require_auth": true,
		"auth_secret": "file-secret",
		"auth_issuer": "file-issuer",
		"auth_audience": "file-audience"
	}`)
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load file: %v", err)
	}
	if !loaded.RequireAuth || loaded.AuthSecret != "file-secret" ||
		loaded.AuthIssuer != "file-issuer" || loaded.AuthAudience != "file-audience" {
		t.Errorf("file auth fields not loaded: %+v", loaded)
	}
	if loaded.Listen != ":9090" || loaded.UseMockUpstream {
		t.Errorf("file overrides not applied: listen=%q mock=%v", loaded.Listen, loaded.UseMockUpstream)
	}
	if !loaded.RedactRequest || !loaded.RedactResponse || loaded.AuditFile != "audit.jsonl" {
		t.Errorf("defaults not preserved for missing file fields: %+v", loaded)
	}

	secretOnly := writeConfig(t, `{"require_auth": true, "auth_secret": "only-secret"}`)
	loaded, err = config.Load(secretOnly)
	if err != nil {
		t.Fatalf("Load require_auth with secret only: %v", err)
	}
	if !loaded.RequireAuth || loaded.AuthSecret != "only-secret" || loaded.AuthIssuer != "" || loaded.AuthAudience != "" {
		t.Errorf("unexpected fields for secret-only config: %+v", loaded)
	}

	if _, err := config.Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Errorf("Load missing config file succeeded, want error")
	}
	if _, err := config.Load(writeConfig(t, "{not json")); err == nil {
		t.Errorf("Load malformed JSON succeeded, want error")
	}

	loaded, err = config.Load("")
	if err != nil {
		t.Fatalf("Load empty path: %v", err)
	}
	if loaded.RequireAuth || loaded.AuthSecret != "" || loaded.AuthIssuer != "" || loaded.AuthAudience != "" {
		t.Errorf("Load empty path with clean env enabled auth: %+v", loaded)
	}
}

func TestConfigEnvironmentOverrides(t *testing.T) {
	t.Run("env overrides file for all auth fields", func(t *testing.T) {
		isolateAuthEnv(t)
		path := writeConfig(t, `{
			"require_auth": false,
			"auth_secret": "file-secret",
			"auth_issuer": "file-issuer",
			"auth_audience": "file-audience"
		}`)
		t.Setenv("OSP_REQUIRE_AUTH", "true")
		t.Setenv("OSP_AUTH_SECRET", "env-secret")
		t.Setenv("OSP_AUTH_ISSUER", "env-issuer")
		t.Setenv("OSP_AUTH_AUDIENCE", "env-audience")

		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if !cfg.RequireAuth || cfg.AuthSecret != "env-secret" ||
			cfg.AuthIssuer != "env-issuer" || cfg.AuthAudience != "env-audience" {
			t.Errorf("env did not override file: %+v", cfg)
		}
	})

	t.Run("env overrides defaults with empty path", func(t *testing.T) {
		isolateAuthEnv(t)
		t.Setenv("OSP_REQUIRE_AUTH", "true")
		t.Setenv("OSP_AUTH_SECRET", "env-secret")
		t.Setenv("OSP_AUTH_ISSUER", "env-issuer")
		t.Setenv("OSP_AUTH_AUDIENCE", "env-audience")

		cfg, err := config.Load("")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if !cfg.RequireAuth || cfg.AuthSecret != "env-secret" ||
			cfg.AuthIssuer != "env-issuer" || cfg.AuthAudience != "env-audience" {
			t.Errorf("env not applied with empty path: %+v", cfg)
		}
		if cfg.Listen != ":8080" {
			t.Errorf("default Listen = %q, want :8080", cfg.Listen)
		}
	})

	t.Run("partial env override preserves file fields", func(t *testing.T) {
		isolateAuthEnv(t)
		path := writeConfig(t, `{
			"require_auth": true,
			"auth_secret": "file-secret",
			"auth_issuer": "file-issuer",
			"auth_audience": "file-audience"
		}`)
		t.Setenv("OSP_AUTH_AUDIENCE", "env-audience")

		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if !cfg.RequireAuth || cfg.AuthSecret != "file-secret" ||
			cfg.AuthIssuer != "file-issuer" || cfg.AuthAudience != "env-audience" {
			t.Errorf("partial env override wrong: %+v", cfg)
		}
	})

	t.Run("empty env value clears file fields", func(t *testing.T) {
		isolateAuthEnv(t)
		path := writeConfig(t, `{
			"require_auth": false,
			"auth_secret": "file-secret",
			"auth_issuer": "file-issuer",
			"auth_audience": "file-audience"
		}`)
		t.Setenv("OSP_AUTH_SECRET", "")
		t.Setenv("OSP_AUTH_ISSUER", "")
		t.Setenv("OSP_AUTH_AUDIENCE", "")

		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.RequireAuth || cfg.AuthSecret != "" || cfg.AuthIssuer != "" || cfg.AuthAudience != "" {
			t.Errorf("empty env values did not clear file fields: %+v", cfg)
		}
	})

	t.Run("env require_auth false overrides file true", func(t *testing.T) {
		isolateAuthEnv(t)
		path := writeConfig(t, `{"require_auth": true, "auth_secret": "file-secret"}`)
		t.Setenv("OSP_REQUIRE_AUTH", "false")

		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.RequireAuth {
			t.Errorf("OSP_REQUIRE_AUTH=false did not override file require_auth=true")
		}
		if cfg.AuthSecret != "file-secret" {
			t.Errorf("secret = %q, want file-secret", cfg.AuthSecret)
		}
	})
}

func TestConfigRejectsInvalidAuthConfiguration(t *testing.T) {
	for _, raw := range []string{"maybe", "", "   ", "yes", "on", "2"} {
		t.Run(fmt.Sprintf("invalid OSP_REQUIRE_AUTH %q", raw), func(t *testing.T) {
			isolateAuthEnv(t)
			t.Setenv("OSP_REQUIRE_AUTH", raw)
			if _, err := config.Load(""); err == nil {
				t.Errorf("Load with OSP_REQUIRE_AUTH=%q succeeded, want error", raw)
			}
		})
	}

	t.Run("require_auth true missing secret from file", func(t *testing.T) {
		isolateAuthEnv(t)
		if _, err := config.Load(writeConfig(t, `{"require_auth": true}`)); err == nil {
			t.Errorf("Load succeeded with require_auth=true and no secret")
		}
	})

	t.Run("require_auth true empty secret from file", func(t *testing.T) {
		isolateAuthEnv(t)
		if _, err := config.Load(writeConfig(t, `{"require_auth": true, "auth_secret": ""}`)); err == nil {
			t.Errorf("Load succeeded with require_auth=true and empty secret")
		}
	})

	t.Run("require_auth true whitespace secret from file", func(t *testing.T) {
		isolateAuthEnv(t)
		if _, err := config.Load(writeConfig(t, `{"require_auth": true, "auth_secret": "   "}`)); err == nil {
			t.Errorf("Load succeeded with require_auth=true and whitespace secret")
		}
	})

	t.Run("require_auth true via env without secret", func(t *testing.T) {
		isolateAuthEnv(t)
		t.Setenv("OSP_REQUIRE_AUTH", "true")
		if _, err := config.Load(""); err == nil {
			t.Errorf("Load succeeded with OSP_REQUIRE_AUTH=true and no secret")
		}
	})

	t.Run("require_auth true file with env clearing secret", func(t *testing.T) {
		isolateAuthEnv(t)
		path := writeConfig(t, `{"require_auth": true, "auth_secret": "file-secret"}`)
		t.Setenv("OSP_AUTH_SECRET", "")
		if _, err := config.Load(path); err == nil {
			t.Errorf("Load succeeded with require_auth=true after env cleared secret")
		}
	})

	t.Run("whitespace secret with require_auth false", func(t *testing.T) {
		isolateAuthEnv(t)
		if _, err := config.Load(writeConfig(t, `{"require_auth": false, "auth_secret": "   "}`)); err == nil {
			t.Errorf("Load succeeded with whitespace-only auth_secret")
		}
		isolateAuthEnv(t)
		t.Setenv("OSP_AUTH_SECRET", "   ")
		if _, err := config.Load(""); err == nil {
			t.Errorf("Load succeeded with whitespace-only OSP_AUTH_SECRET")
		}
	})
}

func TestConfigAuthSecretWhitespaceHygiene(t *testing.T) {
	const rawSecret = "s3cr3t-token"
	for _, secret := range []string{"   ", " " + rawSecret, rawSecret + " ", " " + rawSecret + " ", "\t" + rawSecret + "\n"} {
		t.Run("file rejects padded secret with require_auth false", func(t *testing.T) {
			isolateAuthEnv(t)
			path := writeConfig(t, fmt.Sprintf(`{"require_auth": false, "auth_secret": %q}`, secret))
			_, err := config.Load(path)
			if err == nil {
				t.Fatalf("Load accepted padded auth_secret %q", secret)
			}
			if !strings.Contains(err.Error(), "whitespace") {
				t.Errorf("error = %q, want whitespace validation message", err.Error())
			}
			if strings.Contains(err.Error(), rawSecret) {
				t.Errorf("error leaked auth_secret value: %q", err.Error())
			}
		})

		t.Run("file rejects padded secret with require_auth true", func(t *testing.T) {
			isolateAuthEnv(t)
			path := writeConfig(t, fmt.Sprintf(`{"require_auth": true, "auth_secret": %q}`, secret))
			_, err := config.Load(path)
			if err == nil {
				t.Fatalf("Load accepted padded auth_secret %q", secret)
			}
			if strings.Contains(err.Error(), rawSecret) {
				t.Errorf("error leaked auth_secret value: %q", err.Error())
			}
		})

		t.Run("env rejects padded secret", func(t *testing.T) {
			isolateAuthEnv(t)
			t.Setenv("OSP_AUTH_SECRET", secret)
			_, err := config.Load("")
			if err == nil {
				t.Fatalf("Load accepted padded OSP_AUTH_SECRET %q", secret)
			}
			if !strings.Contains(err.Error(), "whitespace") {
				t.Errorf("error = %q, want whitespace validation message", err.Error())
			}
			if strings.Contains(err.Error(), rawSecret) {
				t.Errorf("error leaked auth_secret value: %q", err.Error())
			}
		})
	}

	t.Run("internal whitespace in secret is preserved from file", func(t *testing.T) {
		isolateAuthEnv(t)
		const secret = "part one part two"
		path := writeConfig(t, `{
			"require_auth": true,
			"auth_secret": "part one part two",
			"auth_issuer": "  issuer  ",
			"auth_audience": "  audience  "
		}`)
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.AuthSecret != secret {
			t.Errorf("AuthSecret = %q, want %q", cfg.AuthSecret, secret)
		}
		if cfg.AuthIssuer != "issuer" || cfg.AuthAudience != "audience" {
			t.Errorf("issuer/audience = %q/%q, want trimmed values", cfg.AuthIssuer, cfg.AuthAudience)
		}
	})

	t.Run("internal whitespace in secret is preserved from env", func(t *testing.T) {
		isolateAuthEnv(t)
		const secret = "part one part two"
		t.Setenv("OSP_AUTH_SECRET", secret)
		cfg, err := config.Load("")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.AuthSecret != secret {
			t.Errorf("AuthSecret = %q, want %q", cfg.AuthSecret, secret)
		}
	})

	t.Run("protected mode without secret still fails while offline mode loads", func(t *testing.T) {
		isolateAuthEnv(t)
		cfg, err := config.Load("")
		if err != nil {
			t.Fatalf("Load offline: %v", err)
		}
		if cfg.RequireAuth || cfg.AuthSecret != "" {
			t.Errorf("offline config = %+v, want no auth", cfg)
		}
		isolateAuthEnv(t)
		t.Setenv("OSP_REQUIRE_AUTH", "true")
		if _, err := config.Load(""); err == nil {
			t.Errorf("Load succeeded with require_auth=true and no secret")
		}
	})
}

func TestLegacySecretEnvEnablesAuth(t *testing.T) {
	isolateAuthEnv(t)
	t.Setenv("OSP_AUTH_SECRET", "legacy-secret")

	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.RequireAuth || cfg.AuthSecret != "legacy-secret" || cfg.AuthIssuer != "" || cfg.AuthAudience != "" {
		t.Fatalf("unexpected legacy config: %+v", cfg)
	}

	gw := &stubGateway{}
	reg := registryWithSecretTool(t)
	mux := buildMux(gw, reg, cfg)

	rr := serveWithToken(mux, http.MethodGet, "/v1/models", "", "")
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("GET /v1/models without token = %d, want 401", rr.Code)
	}
	assertNoRegistryDisclosure(t, rr.Body.String())

	rr = serveWithToken(mux, http.MethodPost, "/v1/chat/completions", "", `{"model":"m"}`)
	if rr.Code != http.StatusUnauthorized || gw.reached {
		t.Errorf("POST /v1/chat/completions without token = %d (reached=%v), want 401", rr.Code, gw.reached)
	}

	rr = serveWithToken(mux, http.MethodGet, "/admin/tools", "", "")
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("GET /admin/tools without token = %d, want 401", rr.Code)
	}
	assertNoRegistryDisclosure(t, rr.Body.String())

	invoke := signClaims(t, "legacy-secret", func(c *auth.Claims) {
		c.Issuer = ""
		c.Audience = ""
		c.Scopes = []string{"gateway:invoke"}
	})
	rr = serveWithToken(mux, http.MethodGet, "/v1/models", invoke, "")
	assertEmptyModelsResponse(t, rr)
	if gw.reached {
		t.Errorf("GET /v1/models reached the gateway")
	}

	rr = serveWithToken(mux, http.MethodPost, "/v1/chat/completions", invoke, `{"model":"m"}`)
	if rr.Code != http.StatusOK || !gw.reached {
		t.Errorf("POST /v1/chat/completions with legacy-secret token = %d (reached=%v), want 200 via gateway", rr.Code, gw.reached)
	}

	gw.reached = false
	admin := signClaims(t, "legacy-secret", func(c *auth.Claims) {
		c.Issuer = ""
		c.Audience = ""
		c.Scopes = []string{"gateway:admin"}
	})
	rr = serveWithToken(mux, http.MethodGet, "/admin/tools", admin, "")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "internal-payments") {
		t.Errorf("GET /admin/tools with admin token = %d %q, want 200 with registry", rr.Code, rr.Body.String())
	}
	if gw.reached {
		t.Errorf("GET /admin/tools reached the gateway")
	}
}

func TestExplicitOfflineMode(t *testing.T) {
	isolateAuthEnv(t)
	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.RequireAuth || cfg.AuthSecret != "" || cfg.AuthIssuer != "" || cfg.AuthAudience != "" {
		t.Fatalf("clean env config enabled auth: %+v", cfg)
	}

	gw := &stubGateway{}
	reg := registryWithSecretTool(t)
	mux := buildMux(gw, reg, cfg)

	rr := serveWithToken(mux, http.MethodGet, "/v1/models", "", "")
	assertEmptyModelsResponse(t, rr)
	if gw.reached {
		t.Errorf("GET /v1/models reached the gateway")
	}

	rr = serveWithToken(mux, http.MethodPost, "/v1/chat/completions", "", `{"model":"m"}`)
	if rr.Code != http.StatusOK || !gw.reached {
		t.Errorf("POST /v1/chat/completions in offline mode = %d (reached=%v), want 200", rr.Code, gw.reached)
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
		t.Errorf("GET /admin/tools reached the gateway")
	}

	rr = serveWithToken(mux, http.MethodGet, "/healthz", "", "")
	if rr.Code != http.StatusOK || strings.TrimSpace(rr.Body.String()) != "ok" {
		t.Errorf("GET /healthz = %d %q, want 200 \"ok\"", rr.Code, rr.Body.String())
	}
}
