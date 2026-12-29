// Copyright 2026 open-security-platform Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

var fixedNow = time.Unix(1_800_000_000, 0)

func nowFn() time.Time { return fixedNow }

// forge builds a token with an arbitrary header/payload signed with HMAC.
func forge(t *testing.T, header, payload map[string]any, key string, h func() []byte) string {
	t.Helper()
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(payload)
	in := b64.EncodeToString(hb) + "." + b64.EncodeToString(pb)
	var sig []byte
	if h != nil {
		sig = h()
	} else {
		m := hmac.New(sha256.New, []byte(key))
		m.Write([]byte(in))
		sig = m.Sum(nil)
	}
	return in + "." + b64.EncodeToString(sig)
}

func hs256Header() map[string]any { return map[string]any{"alg": "HS256", "typ": "JWT"} }

func goodClaims() map[string]any {
	return map[string]any{
		"sub": "alice", "iss": "idp", "aud": "gateway",
		"scopes": []string{"gateway:admin"}, "exp": fixedNow.Add(time.Hour).Unix(),
	}
}

func with(m map[string]any, kv ...any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(out, kv[i].(string))
		} else {
			out[kv[i].(string)] = kv[i+1]
		}
	}
	return out
}

func TestVerifyWithOptionsValid(t *testing.T) {
	tok := forge(t, hs256Header(), goodClaims(), secret, nil)
	c, err := VerifyWithOptions(tok, secret, VerifyOptions{Issuer: "idp", Audience: "gateway", Now: nowFn})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if c.Subject != "alice" || c.Issuer != "idp" || c.Audience != "gateway" || !HasScope(c, "gateway:admin") {
		t.Errorf("unexpected claims %+v", c)
	}
}

func TestVerifyWithOptionsAcceptsSignOutput(t *testing.T) {
	tok, _ := IssueToken("bob", "idp", []string{"read"}, time.Minute, secret)
	if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Issuer: "idp"}); err != nil {
		t.Fatalf("IssueToken output rejected: %v", err)
	}
}

func TestVerifyWithOptionsAudienceArray(t *testing.T) {
	tok := forge(t, hs256Header(), with(goodClaims(), "aud", []string{"other", "gateway"}), secret, nil)
	c, err := VerifyWithOptions(tok, secret, VerifyOptions{Audience: "gateway", Now: nowFn})
	if err != nil || c.Audience != "gateway" {
		t.Fatalf("got %+v, %v", c, err)
	}
	if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Audience: "nope", Now: nowFn}); !errors.Is(err, ErrAudience) {
		t.Errorf("want ErrAudience, got %v", err)
	}
}

func TestVerifyWithOptionsAlgorithms(t *testing.T) {
	// alg checked before signature: bad alg with a *valid* HS256 MAC still fails.
	for _, alg := range []string{"none", "None", "NONE", "HS384", "HS512", "RS256", "ES256", "hs256", "HS256 ", ""} {
		hdr := map[string]any{"alg": alg, "typ": "JWT"}
		tok := forge(t, hdr, goodClaims(), secret, nil)
		if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Now: nowFn}); !errors.Is(err, ErrAlgorithm) {
			t.Errorf("alg %q: want ErrAlgorithm, got %v", alg, err)
		}
	}
	// Missing alg and non-string alg.
	for _, hdr := range []map[string]any{{"typ": "JWT"}, {"alg": 256}, {"alg": []string{"HS256"}}} {
		tok := forge(t, hdr, goodClaims(), secret, nil)
		if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Now: nowFn}); err == nil {
			t.Errorf("header %v accepted", hdr)
		}
	}
}

func TestVerifyWithOptionsNoneUnsigned(t *testing.T) {
	hb, _ := json.Marshal(map[string]any{"alg": "none"})
	pb, _ := json.Marshal(goodClaims())
	for _, tok := range []string{
		b64.EncodeToString(hb) + "." + b64.EncodeToString(pb) + ".",
		b64.EncodeToString(hb) + "." + b64.EncodeToString(pb),
	} {
		if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Now: nowFn}); err == nil {
			t.Errorf("unsigned none token accepted: %q", tok)
		}
	}
}

func TestVerifyWithOptionsAlgConfusion(t *testing.T) {
	// Classic confusion: attacker signs HS384/HS512 with the HS256 key, or
	// claims RS256 but MACs with a public-key-like string used as HMAC secret.
	pub := "-----BEGIN PUBLIC KEY-----fake-----END PUBLIC KEY-----"
	for name, tc := range map[string]struct {
		alg string
		sig func() []byte
	}{
		"HS384 MAC": {"HS384", func() []byte { m := hmac.New(sha512.New384, []byte(secret)); m.Write([]byte("x")); return m.Sum(nil) }},
		"RS256 pub": {"RS256", nil},
	} {
		tok := forge(t, map[string]any{"alg": tc.alg}, goodClaims(), pub, tc.sig)
		if _, err := VerifyWithOptions(tok, pub, VerifyOptions{Now: nowFn}); !errors.Is(err, ErrAlgorithm) {
			t.Errorf("%s: want ErrAlgorithm, got %v", name, err)
		}
	}
}

func TestVerifyWithOptionsWrongSecretAndTamper(t *testing.T) {
	tok := forge(t, hs256Header(), goodClaims(), secret, nil)
	if _, err := VerifyWithOptions(tok, "other", VerifyOptions{Now: nowFn}); !errors.Is(err, ErrSignature) {
		t.Errorf("wrong secret: %v", err)
	}
	p := strings.Split(tok, ".")
	// Payload tamper (escalate scope) keeping the original signature.
	evil := forge(t, hs256Header(), with(goodClaims(), "scopes", []string{"root"}), secret, nil)
	ep := strings.Split(evil, ".")
	if _, err := VerifyWithOptions(p[0]+"."+ep[1]+"."+p[2], secret, VerifyOptions{Now: nowFn}); !errors.Is(err, ErrSignature) {
		t.Errorf("payload tamper: %v", err)
	}
	// Signature bit flip.
	sig := []byte(p[2])
	if sig[0] == 'A' {
		sig[0] = 'B'
	} else {
		sig[0] = 'A'
	}
	if _, err := VerifyWithOptions(p[0]+"."+p[1]+"."+string(sig), secret, VerifyOptions{Now: nowFn}); err == nil {
		t.Error("flipped signature accepted")
	}
	// Header tamper (re-encoded header changes signing input).
	h2 := b64.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT","kid":"x"}`))
	if _, err := VerifyWithOptions(h2+"."+p[1]+"."+p[2], secret, VerifyOptions{Now: nowFn}); !errors.Is(err, ErrSignature) {
		t.Errorf("header tamper: %v", err)
	}
}

func TestVerifyWithOptionsEmptySecret(t *testing.T) {
	tok := forge(t, hs256Header(), goodClaims(), "", nil)
	if _, err := VerifyWithOptions(tok, "", VerifyOptions{Now: nowFn}); !errors.Is(err, ErrEmptySecret) {
		t.Errorf("want ErrEmptySecret, got %v", err)
	}
}

func TestVerifyWithOptionsExp(t *testing.T) {
	cases := map[string]struct {
		claims map[string]any
		want   error
	}{
		"missing exp":  {with(goodClaims(), "exp", nil), ErrMissingExp},
		"zero exp":     {with(goodClaims(), "exp", 0), ErrMissingExp},
		"negative exp": {with(goodClaims(), "exp", -5), ErrMissingExp},
		"expired":      {with(goodClaims(), "exp", fixedNow.Add(-time.Minute).Unix()), ErrExpired},
		"exp == now":   {with(goodClaims(), "exp", fixedNow.Unix()), ErrExpired},
		"huge exp":     {with(goodClaims(), "exp", 1e15), ErrMissingExp},
	}
	for name, tc := range cases {
		tok := forge(t, hs256Header(), tc.claims, secret, nil)
		if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Now: nowFn}); !errors.Is(err, tc.want) {
			t.Errorf("%s: want %v, got %v", name, tc.want, err)
		}
	}
	// exp as a string is malformed.
	tok := forge(t, hs256Header(), with(goodClaims(), "exp", "9999999999"), secret, nil)
	if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Now: nowFn}); err == nil {
		t.Error("string exp accepted")
	}
}

func TestVerifyWithOptionsLeewayBoundaries(t *testing.T) {
	const leeway = 30 * time.Second
	opts := VerifyOptions{Leeway: leeway, Now: nowFn}
	check := func(name string, claims map[string]any, o VerifyOptions, want error) {
		t.Helper()
		tok := forge(t, hs256Header(), claims, secret, nil)
		_, err := VerifyWithOptions(tok, secret, o)
		if !errors.Is(err, want) && !(want == nil && err == nil) {
			t.Errorf("%s: want %v, got %v", name, want, err)
		}
	}
	// exp: valid through exp+leeway-1s, expired at exp+leeway.
	check("exp+leeway-1s", with(goodClaims(), "exp", fixedNow.Add(-leeway+time.Second).Unix()), opts, nil)
	check("exp+leeway", with(goodClaims(), "exp", fixedNow.Add(-leeway).Unix()), opts, ErrExpired)
	check("exp+leeway+1s", with(goodClaims(), "exp", fixedNow.Add(-leeway-time.Second).Unix()), opts, ErrExpired)
	check("no leeway exp-1s", with(goodClaims(), "exp", fixedNow.Add(time.Second).Unix()), VerifyOptions{Now: nowFn}, nil)
	check("no leeway exp-1s past", with(goodClaims(), "exp", fixedNow.Add(-time.Second).Unix()), VerifyOptions{Now: nowFn}, ErrExpired)
	// nbf: accepted at nbf-leeway, rejected one second earlier.
	check("nbf now", with(goodClaims(), "nbf", fixedNow.Unix()), VerifyOptions{Now: nowFn}, nil)
	check("nbf future no leeway", with(goodClaims(), "nbf", fixedNow.Add(time.Second).Unix()), VerifyOptions{Now: nowFn}, ErrNotYetValid)
	check("nbf now+leeway", with(goodClaims(), "nbf", fixedNow.Add(leeway).Unix()), opts, nil)
	check("nbf now+leeway+1s", with(goodClaims(), "nbf", fixedNow.Add(leeway+time.Second).Unix()), opts, ErrNotYetValid)
	check("nbf far future", with(goodClaims(), "nbf", fixedNow.Add(24*time.Hour).Unix()), opts, ErrNotYetValid)
	check("nbf string", with(goodClaims(), "nbf", "1"), opts, ErrMalformed)
}

func TestVerifyWithOptionsLeewayLimits(t *testing.T) {
	tok := forge(t, hs256Header(), goodClaims(), secret, nil)
	for _, l := range []time.Duration{-time.Second, MaxLeeway + time.Second} {
		if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Leeway: l, Now: nowFn}); !errors.Is(err, ErrInvalidOption) {
			t.Errorf("leeway %v: want ErrInvalidOption, got %v", l, err)
		}
	}
	if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Leeway: MaxLeeway, Now: nowFn}); err != nil {
		t.Errorf("MaxLeeway rejected: %v", err)
	}
}

func TestVerifyWithOptionsIssuerAudience(t *testing.T) {
	cases := map[string]struct {
		claims map[string]any
		opts   VerifyOptions
		want   error
	}{
		"wrong issuer":     {goodClaims(), VerifyOptions{Issuer: "evil"}, ErrIssuer},
		"missing issuer":   {with(goodClaims(), "iss", nil), VerifyOptions{Issuer: "idp"}, ErrIssuer},
		"issuer prefix":    {goodClaims(), VerifyOptions{Issuer: "id"}, ErrIssuer},
		"wrong audience":   {goodClaims(), VerifyOptions{Audience: "other"}, ErrAudience},
		"missing audience": {with(goodClaims(), "aud", nil), VerifyOptions{Audience: "gateway"}, ErrAudience},
		"empty aud array":  {with(goodClaims(), "aud", []string{}), VerifyOptions{Audience: "gateway"}, ErrAudience},
		"aud wrong type":   {with(goodClaims(), "aud", 5), VerifyOptions{Audience: "gateway"}, ErrMalformed},
	}
	for name, tc := range cases {
		tc.opts.Now = nowFn
		tok := forge(t, hs256Header(), tc.claims, secret, nil)
		if _, err := VerifyWithOptions(tok, secret, tc.opts); !errors.Is(err, tc.want) {
			t.Errorf("%s: want %v, got %v", name, tc.want, err)
		}
	}
	// Not configured -> not required.
	tok := forge(t, hs256Header(), with(goodClaims(), "iss", nil, "aud", nil), secret, nil)
	if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Now: nowFn}); err != nil {
		t.Errorf("unconfigured iss/aud should not be required: %v", err)
	}
}

func TestVerifyWithOptionsMalformed(t *testing.T) {
	good := forge(t, hs256Header(), goodClaims(), secret, nil)
	p := strings.Split(good, ".")
	notJSON := b64.EncodeToString([]byte("not json"))
	for name, tok := range map[string]string{
		"empty":         "",
		"one part":      "abc",
		"two parts":     p[0] + "." + p[1],
		"four parts":    good + ".x",
		"empty header":  "." + p[1] + "." + p[2],
		"empty payload": p[0] + ".." + p[2],
		"empty sig":     p[0] + "." + p[1] + ".",
		"bad b64 hdr":   "!!!." + p[1] + "." + p[2],
		"bad b64 sig":   p[0] + "." + p[1] + ".!!!",
		"hdr not json":  notJSON + "." + p[1] + "." + p[2],
		"padded sig":    p[0] + "." + p[1] + "." + p[2] + "=",
	} {
		if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Now: nowFn}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Payload that is validly signed but not JSON.
	in := p[0] + "." + notJSON
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(in))
	tok := in + "." + b64.EncodeToString(m.Sum(nil))
	if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Now: nowFn}); !errors.Is(err, ErrMalformed) {
		t.Errorf("signed non-JSON payload: want ErrMalformed, got %v", err)
	}
}

func TestVerifyWithOptionsIssuedAt(t *testing.T) {
	t.Run("absent iat is optional", func(t *testing.T) {
		tok := forge(t, hs256Header(), goodClaims(), secret, nil)
		c, err := VerifyWithOptions(tok, secret, VerifyOptions{Now: nowFn})
		if err != nil {
			t.Fatalf("verify without iat: %v", err)
		}
		if c.IssuedAt != 0 {
			t.Errorf("IssuedAt = %d, want 0", c.IssuedAt)
		}
	})

	t.Run("valid numeric iat is accepted and returned", func(t *testing.T) {
		tok := forge(t, hs256Header(), with(goodClaims(), "iat", fixedNow.Unix()), secret, nil)
		c, err := VerifyWithOptions(tok, secret, VerifyOptions{Now: nowFn})
		if err != nil {
			t.Fatalf("verify with valid iat: %v", err)
		}
		if c.IssuedAt != fixedNow.Unix() {
			t.Errorf("IssuedAt = %d, want %d", c.IssuedAt, fixedNow.Unix())
		}
	})

	for name, iat := range map[string]any{
		"string":         "1800000000",
		"null":           nil,
		"object":         map[string]any{},
		"array":          []any{},
		"bool":           true,
		"zero":           0,
		"negative":       -1,
		"large negative": -1e10,
		"huge":           1e20,
	} {
		t.Run("bad iat "+name, func(t *testing.T) {
			claims := with(goodClaims(), "iat", iat)
			if iat == nil {
				claims["iat"] = nil
			}
			tok := forge(t, hs256Header(), claims, secret, nil)
			if _, err := VerifyWithOptions(tok, secret, VerifyOptions{Now: nowFn}); !errors.Is(err, ErrMalformed) {
				t.Errorf("iat %v: want ErrMalformed, got %v", iat, err)
			}
		})
	}
}

func TestLegacyVerifyUnchanged(t *testing.T) {
	// Legacy Verify must keep accepting tokens with no exp (compat).
	tok, err := Sign(Claims{Subject: "legacy"}, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(tok, secret); err != nil {
		t.Errorf("legacy Verify changed: %v", err)
	}
	if _, err := VerifyWithOptions(tok, secret, VerifyOptions{}); !errors.Is(err, ErrMissingExp) {
		t.Errorf("strict must reject missing exp, got %v", err)
	}
}

func TestProtectedMiddleware(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	opts := VerifyOptions{Issuer: "idp", Leeway: DefaultLeeway}
	valid, _ := IssueToken("a", "idp", []string{"admin"}, time.Minute, secret)
	noScope, _ := IssueToken("a", "idp", []string{"read"}, time.Minute, secret)
	wrongIss, _ := IssueToken("a", "evil", []string{"admin"}, time.Minute, secret)
	legacyNoExp, _ := Sign(Claims{Subject: "a", Issuer: "idp", Scopes: []string{"admin"}}, secret)
	noneTok := func() string {
		hb, _ := json.Marshal(map[string]any{"alg": "none"})
		pb, _ := json.Marshal(goodClaims())
		return b64.EncodeToString(hb) + "." + b64.EncodeToString(pb) + "."
	}()

	for name, tc := range map[string]struct {
		secret string
		opts   VerifyOptions
		token  string
		want   int
	}{
		"valid":              {secret, opts, valid, 200},
		"no token":           {secret, opts, "", 401},
		"missing scope":      {secret, opts, noScope, 403},
		"wrong issuer":       {secret, opts, wrongIss, 401},
		"no exp":             {secret, opts, legacyNoExp, 401},
		"none alg":           {secret, opts, noneTok, 401},
		"empty secret fails": {"", opts, valid, 500},
		"empty secret no tk": {"", opts, "", 500},
		"bad leeway":         {secret, VerifyOptions{Leeway: time.Hour}, valid, 500},
	} {
		rr := serve(ProtectedMiddleware(tc.secret, "admin", tc.opts, ok), "GET", "/x", tc.token)
		if rr.Code != tc.want {
			t.Errorf("%s: got %d want %d", name, rr.Code, tc.want)
		}
	}
}
