// Copyright 2026 open-security-platform Authors.
// SPDX-License-Identifier: AGPL-3.0-only

// Package auth provides shared OIDC-style JWT authentication and RBAC for the
// Go components of open-security-platform (Phase-1 backbone).
//
// It verifies HS256-signed JWTs (the subset of OIDC needed for service-to-service
// trust) using stdlib only, so any component can accept a token minted by the
// platform's IdP (a real Keycloak in production, the bundled mock IdP offline).
// Tokens minted/verified here use the same claims shape across components, so a
// token issued for one component is accepted by another.
package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"
)

// Claims is the platform JWT claims set.
type Claims struct {
	Subject  string   `json:"sub"`
	Issuer   string   `json:"iss,omitempty"`
	Audience string   `json:"aud,omitempty"`
	Scopes   []string `json:"scopes,omitempty"`
	Roles    []string `json:"roles,omitempty"` // RBAC roles (see platform/rbac)
	Tenant   string   `json:"tenant,omitempty"`
	IssuedAt int64    `json:"iat,omitempty"`
	Expires  int64    `json:"exp,omitempty"`
}

// Errors returned by Verify and VerifyWithOptions.
var (
	ErrMalformed = errors.New("auth: malformed token")
	ErrSignature = errors.New("auth: invalid signature")
	ErrExpired   = errors.New("auth: token expired")

	// Errors returned only by the strict, options-aware verifier.
	ErrAlgorithm     = errors.New("auth: unsupported token algorithm")
	ErrMissingExp    = errors.New("auth: token has no valid exp")
	ErrNotYetValid   = errors.New("auth: token not yet valid (nbf)")
	ErrIssuer        = errors.New("auth: issuer mismatch")
	ErrAudience      = errors.New("auth: audience mismatch")
	ErrEmptySecret   = errors.New("auth: empty secret")
	ErrInvalidOption = errors.New("auth: invalid verify options")
)

var b64 = base64.RawURLEncoding

// IssueToken mints an HS256 JWT for subject with the given scopes and TTL.
// Used by the mock IdP and tests; a real deployment uses Keycloak instead.
func IssueToken(subject, issuer string, scopes []string, ttl time.Duration, secret string) (string, error) {
	now := time.Now()
	return Sign(Claims{
		Subject:  subject,
		Issuer:   issuer,
		Scopes:   scopes,
		IssuedAt: now.Unix(),
		Expires:  now.Add(ttl).Unix(),
	}, secret)
}

// Sign encodes claims as an HS256 JWT.
func Sign(claims Claims, secret string) (string, error) {
	header := map[string]string{"alg": "HS256", "typ": "JWT"}
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	sig := mac([]byte(signingInput), secret)
	return signingInput + "." + b64.EncodeToString(sig), nil
}

// Verify checks the HS256 signature and expiry and returns the claims.
//
// Verify is the LEGACY verifier, kept unchanged for existing consumers: it does
// not inspect the header alg, accepts a token without exp, ignores nbf, iss and
// aud, and accepts an empty secret. New protected paths must use
// VerifyWithOptions (or ProtectedMiddleware) instead.
func Verify(token, secret string) (Claims, error) {
	var claims Claims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, ErrMalformed
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return claims, ErrMalformed
	}
	if !hmac.Equal(sig, mac([]byte(signingInput), secret)) {
		return claims, ErrSignature
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return claims, ErrMalformed
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return claims, ErrMalformed
	}
	if claims.Expires != 0 && time.Now().Unix() > claims.Expires {
		return claims, ErrExpired
	}
	return claims, nil
}

// HasScope reports whether the claims carry the given scope. An empty required
// scope always matches (used to require only authentication, not a role).
func HasScope(claims Claims, scope string) bool {
	if scope == "" {
		return true
	}
	for _, s := range claims.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// Middleware guards next with HS256 JWT authentication. A missing/invalid token
// yields 401; a valid token lacking requiredScope yields 403. A empty secret
// disables auth (passthrough) so components stay open by default offline.
func Middleware(secret, requiredScope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if secret == "" {
			next.ServeHTTP(w, r)
			return
		}
		token := bearer(r)
		if token == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		claims, err := Verify(token, secret)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !HasScope(claims, requiredScope) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func mac(data []byte, secret string) []byte {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write(data)
	return h.Sum(nil)
}

// Leeway bounds for the strict verifier. Leeway must be configured explicitly
// (the zero value means none); it is capped so a misconfiguration cannot
// quietly widen the validity window.
const (
	DefaultLeeway = 30 * time.Second
	MaxLeeway     = 2 * time.Minute
)

// maxNumericDate bounds exp/nbf so absurd values cannot overflow time math.
const maxNumericDate = 1e11

// VerifyOptions configures VerifyWithOptions.
type VerifyOptions struct {
	// Issuer, when non-empty, must equal the token's iss claim exactly.
	Issuer string
	// Audience, when non-empty, must be present in the token's aud claim
	// (a string or an array of strings).
	Audience string
	// Leeway is the clock-skew tolerance applied to exp and nbf. It must be in
	// [0, MaxLeeway]. Zero means no leeway.
	Leeway time.Duration
	// Now overrides the clock (tests). Defaults to time.Now.
	Now func() time.Time
}

type strictWire struct {
	Subject string          `json:"sub"`
	Issuer  string          `json:"iss"`
	Aud     json.RawMessage `json:"aud"`
	Scopes  []string        `json:"scopes"`
	Roles   []string        `json:"roles"`
	Tenant  string          `json:"tenant"`
	IAT     json.RawMessage `json:"iat"`
	Exp     json.RawMessage `json:"exp"`
	Nbf     json.RawMessage `json:"nbf"`
}

// VerifyWithOptions is the strict HS256 verifier. In order it: rejects an empty
// secret, requires exactly three non-empty segments, requires the JWT header
// alg to be exactly "HS256" (before any signature work), verifies the
// signature in constant time, then requires a valid exp, validates nbf, and
// checks the configured issuer and audience. exp/nbf use leeway from opts:
// a token is expired once now >= exp+leeway, and not yet valid while
// now+leeway < nbf.
func VerifyWithOptions(token, secret string, opts VerifyOptions) (Claims, error) {
	var claims Claims
	if secret == "" {
		return claims, ErrEmptySecret
	}
	if opts.Leeway < 0 || opts.Leeway > MaxLeeway {
		return claims, ErrInvalidOption
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return claims, ErrMalformed
	}
	rawHeader, err := b64.DecodeString(parts[0])
	if err != nil {
		return claims, ErrMalformed
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		return claims, ErrMalformed
	}
	if header.Alg != "HS256" {
		return claims, ErrAlgorithm
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return claims, ErrMalformed
	}
	if !hmac.Equal(sig, mac([]byte(parts[0]+"."+parts[1]), secret)) {
		return claims, ErrSignature
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return claims, ErrMalformed
	}
	var w strictWire
	if err := json.Unmarshal(payload, &w); err != nil {
		return claims, ErrMalformed
	}

	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	t := now()

	if len(w.Exp) == 0 || string(w.Exp) == "null" {
		return claims, ErrMissingExp
	}
	exp, ok := numericDate(w.Exp)
	if !ok || exp.Unix() <= 0 {
		return claims, ErrMissingExp
	}
	if !t.Before(exp.Add(opts.Leeway)) {
		return claims, ErrExpired
	}
	if len(w.Nbf) > 0 && string(w.Nbf) != "null" {
		nbf, ok := numericDate(w.Nbf)
		if !ok {
			return claims, ErrMalformed
		}
		if t.Add(opts.Leeway).Before(nbf) {
			return claims, ErrNotYetValid
		}
	}

	auds, err := audiences(w.Aud)
	if err != nil {
		return claims, ErrMalformed
	}
	if opts.Issuer != "" && w.Issuer != opts.Issuer {
		return claims, ErrIssuer
	}
	matchedAud := ""
	if len(auds) > 0 {
		matchedAud = auds[0]
	}
	if opts.Audience != "" {
		found := false
		for _, a := range auds {
			if a == opts.Audience {
				found = true
				break
			}
		}
		if !found {
			return claims, ErrAudience
		}
		matchedAud = opts.Audience
	}

	claims = Claims{
		Subject:  w.Subject,
		Issuer:   w.Issuer,
		Audience: matchedAud,
		Scopes:   w.Scopes,
		Roles:    w.Roles,
		Tenant:   w.Tenant,
		Expires:  exp.Unix(),
	}
	if len(w.IAT) > 0 {
		iat, ok := numericDate(w.IAT)
		if !ok || iat.Unix() <= 0 {
			return claims, ErrMalformed
		}
		claims.IssuedAt = iat.Unix()
	}
	return claims, nil
}

// numericDate converts a JSON NumericDate (seconds, possibly fractional).
func numericDate(raw json.RawMessage) (time.Time, bool) {
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || math.IsNaN(f) || math.Abs(f) > maxNumericDate {
		return time.Time{}, false
	}
	sec := math.Floor(f)
	return time.Unix(int64(sec), int64((f-sec)*1e9)), true
}

// audiences decodes an aud claim that is absent, a string, or a string array.
func audiences(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}, nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return nil, err
	}
	return many, nil
}

// ProtectedMiddleware guards next with the strict verifier. Unlike Middleware
// it NEVER passes through: an empty secret or invalid options fail closed with
// 500 (misconfiguration), a missing/invalid token yields 401, and a valid
// token lacking requiredScope yields 403. Use it for new protected paths.
func ProtectedMiddleware(secret, requiredScope string, opts VerifyOptions, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if secret == "" || opts.Leeway < 0 || opts.Leeway > MaxLeeway {
			http.Error(w, "auth misconfigured", http.StatusInternalServerError)
			return
		}
		token := bearer(r)
		if token == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		claims, err := VerifyWithOptions(token, secret, opts)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !HasScope(claims, requiredScope) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
