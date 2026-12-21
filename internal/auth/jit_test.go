package auth

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/sharedstate"
	"github.com/aBITnav/cloudsql-edge/internal/sharedstate/resptest"
)

func jitTestCfg() config.AuthConfig {
	return config.AuthConfig{
		Issuer:      "cloudsql-edge",
		SigningKeys: []config.SigningKey{{KeyID: "k1", Secret: "0123456789abcdef0123456789abcdef"}},
		JIT:         config.JITConfig{Enabled: true, DefaultTTL: 5 * time.Minute, MaxTTL: 30 * time.Minute, RequireTicketID: true},
	}
}

func TestJITSingleUseAndRevocation(t *testing.T) {
	a, err := NewAuthenticator(jitTestCfg(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.MintJITToken("sre-lead", JITMintRequest{Subject: "oncall-bot"}); err == nil {
		t.Fatal("expected error when ticket_id is missing")
	}
	if _, _, err := a.MintJITToken("sre-lead", JITMintRequest{Subject: "x", TicketID: "T", Scopes: []string{ScopeAdmin}}); err == nil {
		t.Fatal("expected JIT admin scope to be rejected")
	}

	tok, rec, err := a.MintJITToken("sre-lead", JITMintRequest{
		Subject: "oncall-bot", TicketID: "INC-402", TTLSeconds: 120, MaxUses: 1,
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
		t.Fatalf("2nd use of single-use JIT token must fail, got %v", err)
	}

	tok2, rec2, err := a.MintJITToken("sre-lead", JITMintRequest{Subject: "sub-agent", TicketID: "INC-403", MaxUses: 10})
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
	if got := a.ListJITTokens(); len(got) != 2 {
		t.Fatalf("expected 2 listed JIT records, got %d", len(got))
	}
}

// Regression for the red-team finding: a single-use token was accepted 5 more times on a second replica.
// With a shared Redis store and the use limit signed into the token, the second replica must reject it.
func TestJITSingleUseEnforcedAcrossReplicasWithSharedStore(t *testing.T) {
	fake := resptest.New()
	newReplica := func() *Authenticator {
		a, err := NewAuthenticator(jitTestCfg(), nil)
		if err != nil {
			t.Fatal(err)
		}
		a.SetSharedStore(sharedstate.NewRedis(config.SharedStateConfig{Backend: "redis", Addr: "fake:6379"}, fake.Dial))
		return a
	}
	replicaA, replicaB := newReplica(), newReplica()

	tok, rec, err := replicaA.MintJITToken("admin", JITMintRequest{Subject: "oncall", TicketID: "INC-1", MaxUses: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replicaA.AuthenticateToken(context.Background(), tok); err != nil {
		t.Fatalf("first use on replica A failed: %v", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := replicaB.AuthenticateToken(context.Background(), tok); !errors.Is(err, ErrTokenExhaustedOrRevoked) {
			t.Fatalf("replica B accepted exhausted single-use token (attempt %d): %v", i+1, err)
		}
	}

	// Revocation on replica B is visible on replica A.
	tok2, rec2, _ := replicaA.MintJITToken("admin", JITMintRequest{Subject: "oncall", TicketID: "INC-2", MaxUses: 0})
	if !replicaB.RevokeJITToken(rec2.TokenID) {
		t.Fatal("replica B could not revoke token minted on replica A")
	}
	if _, err := replicaA.AuthenticateToken(context.Background(), tok2); !errors.Is(err, ErrTokenExhaustedOrRevoked) {
		t.Fatalf("revocation not visible across replicas: %v", err)
	}
	_ = rec
}

// Restart regression: memory-only state used to "forget" a single-use token after a process restart.
// The use limit is now in the signed claims, so a fresh authenticator sharing the store still enforces it,
// and a JIT token is rejected (fail closed) when the shared store is unreachable.
func TestJITFailsClosedWhenSharedStoreDown(t *testing.T) {
	a, _ := NewAuthenticator(jitTestCfg(), nil)
	tok, _, err := a.MintJITToken("admin", JITMintRequest{Subject: "oncall", TicketID: "INC-9", MaxUses: 1})
	if err != nil {
		t.Fatal(err)
	}
	down := sharedstate.NewRedis(config.SharedStateConfig{Backend: "redis", Addr: "down:6379"},
		func(context.Context) (net.Conn, error) { return nil, errors.New("connection refused") })
	a.SetSharedStore(down)
	if _, err := a.AuthenticateToken(context.Background(), tok); !errors.Is(err, ErrTokenExhaustedOrRevoked) {
		t.Fatalf("JIT token must be rejected when shared store is down, got %v", err)
	}
}
