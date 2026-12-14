package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"google.golang.org/api/idtoken"
)

type stubOIDCValidator struct {
	payload *idtoken.Payload
	err     error
}

func (s stubOIDCValidator) Validate(_ context.Context, _, _ string) (*idtoken.Payload, error) {
	return s.payload, s.err
}

func TestHMACJWTMintVerifyAndKeyRotation(t *testing.T) {
	cfg := config.AuthConfig{
		Issuer: "cloudsql-edge-test",
		SigningKeys: []config.SigningKey{
			{KeyID: "k2", Secret: strings.Repeat("2", 40)},
			{KeyID: "k1", Secret: strings.Repeat("1", 40)},
		},
	}
	a, err := NewAuthenticator(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Mint with older key k1 to verify rotation works seamlessly.
	tok, err := a.MintToken("k1", Claims{
		Subject:   "cf-worker-prod",
		Scopes:    []string{ScopeQueryRead, ScopeMCP},
		ReadOnly:  true,
		MaxRows:   500,
		TimeoutMS: 5000,
	})
	if err != nil {
		t.Fatalf("MintToken failed: %v", err)
	}

	p, err := a.AuthenticateToken(context.Background(), tok)
	if err != nil {
		t.Fatalf("AuthenticateToken failed: %v", err)
	}
	if p.Subject != "cf-worker-prod" || p.KeyID != "k1" || !p.ReadOnly || p.MaxRows != 500 {
		t.Fatalf("unexpected principal: %+v", p)
	}
	if !p.HasScope(ScopeQueryRead) || p.HasScope(ScopeQueryWrite) {
		t.Fatalf("unexpected scopes: %+v", p.Scopes)
	}

	// Tampering signature must fail.
	tampered := tok[:len(tok)-2] + "xx"
	if _, err := a.AuthenticateToken(context.Background(), tampered); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for tampered signature, got: %v", err)
	}
}

func TestHMACJWTExpiration(t *testing.T) {
	a, err := NewAuthenticator(config.AuthConfig{
		Issuer:      "cloudsql-edge",
		SigningKeys: []config.SigningKey{{KeyID: "k1", Secret: strings.Repeat("x", 32)}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	expiredTok, err := a.MintToken("k1", Claims{
		Subject:   "expired-worker",
		IssuedAt:  time.Now().Add(-2 * time.Hour).Unix(),
		ExpiresAt: time.Now().Add(-1 * time.Hour).Unix(),
		Scopes:    []string{ScopeQueryRead},
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := a.AuthenticateToken(context.Background(), expiredTok); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expected ErrExpiredToken, got: %v", err)
	}
}

func TestStaticAPIKeyHashedComparison(t *testing.T) {
	rawKey := "cse_live_super_secret_key_999"
	sum := sha256.Sum256([]byte(rawKey))

	a, err := NewAuthenticator(config.AuthConfig{
		APIKeys: []config.StaticAPIKeyCfg{
			{
				Name:       "ci-runner",
				SHA256Hash: hex.EncodeToString(sum[:]),
				Scopes:     []string{ScopeQueryRead},
				ReadOnly:   true,
			},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	p, err := a.AuthenticateToken(context.Background(), rawKey)
	if err != nil {
		t.Fatalf("expected API key auth success, got: %v", err)
	}
	if p.Subject != "apikey:ci-runner" || !p.ReadOnly {
		t.Fatalf("unexpected principal: %+v", p)
	}
}

func TestGoogleOIDCAllowedDomainsAndEmails(t *testing.T) {
	validator := stubOIDCValidator{
		payload: &idtoken.Payload{
			Subject: "1234567890",
			Claims: map[string]any{
				"email":          "edge-sa@my-proj.iam.gserviceaccount.com",
				"email_verified": true,
			},
		},
	}
	a, err := NewAuthenticator(config.AuthConfig{
		OIDC: config.OIDCConfig{
			Enabled:        true,
			Audience:       "https://edge.example.com",
			AllowedDomains: []string{"my-proj.iam.gserviceaccount.com"},
			DefaultScopes:  []string{ScopeQueryRead, ScopeQueryWrite},
		},
	}, validator)
	if err != nil {
		t.Fatal(err)
	}

	// Standard RS256-shaped header + payload + sig
	rs256Header := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
	fakeToken := rs256Header + ".e30.sig"

	p, err := a.AuthenticateToken(context.Background(), fakeToken)
	if err != nil {
		t.Fatalf("expected OIDC auth success, got: %v", err)
	}
	if p.AuthMethod != "google_oidc" || p.Subject != "edge-sa@my-proj.iam.gserviceaccount.com" {
		t.Fatalf("unexpected OIDC principal: %+v", p)
	}

	// Disallowed domain must fail with ErrUntrustedPrincipal.
	a.cfg.OIDC.AllowedDomains = []string{"other-proj.iam.gserviceaccount.com"}
	if _, err := a.AuthenticateToken(context.Background(), fakeToken); !errors.Is(err, ErrUntrustedPrincipal) {
		t.Fatalf("expected ErrUntrustedPrincipal, got: %v", err)
	}
}

func TestExtractTokenSources(t *testing.T) {
	req1 := httptest.NewRequest(http.MethodGet, "/v1/ws", nil)
	req1.Header.Set("Sec-WebSocket-Protocol", "cloudsql-edge.v1, bearer.my-ws-jwt")
	if got := ExtractToken(req1); got != "my-ws-jwt" {
		t.Fatalf("expected my-ws-jwt, got %q", got)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/v1/query", nil)
	req2.Header.Set("X-CloudSQL-Edge-Token", "custom-hdr-tok")
	if got := ExtractToken(req2); got != "custom-hdr-tok" {
		t.Fatalf("expected custom-hdr-tok, got %q", got)
	}

	req3 := httptest.NewRequest(http.MethodPost, "/v1/query", nil)
	req3.Header.Set("Authorization", "Bearer standard-bearer")
	if got := ExtractToken(req3); got != "standard-bearer" {
		t.Fatalf("expected standard-bearer, got %q", got)
	}
}
