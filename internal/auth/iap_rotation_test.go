package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

func TestIAPES256VerificationAndDualKeyHotRotation(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const aud = "/projects/123456/global/backendServices/999"
	iapCfg := config.IAPConfig{
		Enabled:        true,
		Audience:       aud,
		AllowedDomains: []string{"acme.com"},
		DefaultScopes:  []string{ScopeQueryRead, ScopeMCP},
	}
	verifier := NewIAPVerifier(iapCfg, StaticIAPKeySource{"iap-k1": &priv.PublicKey})

	tok, err := SignES256IAPToken(priv, "iap-k1", aud, "accounts.google.com:42", "alice@acme.com", "acme.com", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	authenticator, err := NewAuthenticator(config.AuthConfig{
		Issuer:      "cloudsql-edge",
		SigningKeys: []config.SigningKey{{KeyID: "k1", Secret: "0123456789abcdef0123456789abcdef"}},
		IAP:         iapCfg,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	authenticator.SetIAPVerifier(verifier)

	// 1. Valid IAP ES256 header authenticates and propagates email/hd/tenant_id for RLS
	req := httptest.NewRequest(http.MethodPost, "/v1/query", nil)
	req.Header.Set(iapHeaderName, tok)
	p, err := authenticator.AuthenticateRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("expected valid IAP auth, got: %v", err)
	}
	if p.AuthMethod != "google_iap" || p.Subject != "alice@acme.com" {
		t.Fatalf("unexpected IAP principal: %+v", p)
	}
	if tv, ok := p.ClaimValue("tenant_id"); !ok || tv != "acme.com" {
		t.Fatalf("expected tenant_id=acme.com from IAP hd claim, got %q (%v)", tv, ok)
	}

	// 2. Wrong IAP audience is rejected with ErrInvalidAudience
	badAudTok, _ := SignES256IAPToken(priv, "iap-k1", "/projects/other", "sub", "alice@acme.com", "acme.com", time.Hour)
	if _, err := verifier.Verify(context.Background(), badAudTok); !errors.Is(err, ErrInvalidAudience) {
		t.Fatalf("expected ErrInvalidAudience, got %v", err)
	}

	// 3. Disallowed domain is rejected with ErrUntrustedPrincipal
	badDomTok, _ := SignES256IAPToken(priv, "iap-k1", aud, "sub", "eve@evil.org", "evil.org", time.Hour)
	if _, err := verifier.Verify(context.Background(), badDomTok); !errors.Is(err, ErrUntrustedPrincipal) {
		t.Fatalf("expected ErrUntrustedPrincipal, got %v", err)
	}

	// 4. Zero-downtime dual-key rotation: old k1 token stays valid while new k2 token also verifies
	oldTok, err := authenticator.MintToken("k1", Claims{Subject: "worker-1", Scopes: []string{ScopeQueryRead}})
	if err != nil {
		t.Fatal(err)
	}
	if err := authenticator.RotateSigningKey(config.SigningKey{KeyID: "k2", Secret: "fedcba9876543210fedcba9876543210"}, 2); err != nil {
		t.Fatal(err)
	}
	newTok, err := authenticator.MintToken("k2", Claims{Subject: "worker-2", Scopes: []string{ScopeQueryRead}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authenticator.AuthenticateToken(context.Background(), oldTok); err != nil {
		t.Fatalf("old k1 token should remain valid during dual-key overlap: %v", err)
	}
	if p2, err := authenticator.AuthenticateToken(context.Background(), newTok); err != nil || p2.KeyID != "k2" {
		t.Fatalf("new k2 token verification failed: %+v err=%v", p2, err)
	}
}
