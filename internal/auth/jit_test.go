package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

func TestJITSingleUseAndRevocation(t *testing.T) {
	cfg := config.AuthConfig{
		Issuer: "cloudsql-edge",
		SigningKeys: []config.SigningKey{
			{KeyID: "k1", Secret: "0123456789abcdef0123456789abcdef"},
		},
		JIT: config.JITConfig{
			Enabled:         true,
			DefaultTTL:      5 * time.Minute,
			MaxTTL:          30 * time.Minute,
			RequireTicketID: true,
		},
	}
	a, err := NewAuthenticator(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Missing ticket_id must fail when RequireTicketID=true
	if _, _, err := a.MintJITToken("sre-lead", JITMintRequest{Subject: "oncall-bot"}); err == nil {
		t.Fatal("expected error when ticket_id is missing")
	}

	// Single-use JIT token (max_uses: 1) succeeds ONCE then immediately returns ErrTokenExhaustedOrRevoked!
	tok, rec, err := a.MintJITToken("sre-lead", JITMintRequest{
		Subject:    "oncall-bot",
		TicketID:   "INC-402",
		Reason:     "Emergency hotfix check",
		TTLSeconds: 120,
		MaxUses:    1,
		Scopes:     []string{ScopeQueryRead},
		Attributes: map[string]string{"tenant_id": "acme"},
	})
	if err != nil || rec.TokenID == "" {
		t.Fatalf("MintJITToken failed: %v", err)
	}

	p, err := a.AuthenticateToken(context.Background(), tok)
	if err != nil || p.Attributes["ticket_id"] != "INC-402" {
		t.Fatalf("1st JIT use should succeed: p=%+v err=%v", p, err)
	}
	if _, err := a.AuthenticateToken(context.Background(), tok); !errors.Is(err, ErrTokenExhaustedOrRevoked) {
		t.Fatalf("2nd use of single-use JIT token must fail with ErrTokenExhaustedOrRevoked, got %v", err)
	}

	// Multi-use JIT token can be explicitly revoked mid-flight!
	tok2, rec2, err := a.MintJITToken("sre-lead", JITMintRequest{
		Subject:  "sub-agent",
		TicketID: "INC-403",
		MaxUses:  10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.AuthenticateToken(context.Background(), tok2); err != nil {
		t.Fatalf("1st use of tok2 failed: %v", err)
	}
	if !a.RevokeJITToken(rec2.TokenID) {
		t.Fatal("expected RevokeJITToken to return true")
	}
	if _, err := a.AuthenticateToken(context.Background(), tok2); !errors.Is(err, ErrTokenExhaustedOrRevoked) {
		t.Fatalf("revoked JIT token should fail, got %v", err)
	}
}
