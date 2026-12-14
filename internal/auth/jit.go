package auth

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

var ErrTokenExhaustedOrRevoked = errors.New("JIT break-glass token has been exhausted or revoked")

// JITTokenRecord tracks a minted zero-trust ephemeral break-glass or single-use agent token.
type JITTokenRecord struct {
	TokenID          string            `json:"jti"`
	Subject          string            `json:"sub"`
	IssuedBy         string            `json:"issued_by"`
	TicketID         string            `json:"ticket_id,omitempty"`
	Reason           string            `json:"reason,omitempty"`
	Scopes           []string          `json:"scopes"`
	AllowedDatabases []string          `json:"allowed_databases,omitempty"`
	Attributes       map[string]string `json:"attributes,omitempty"`
	ReadOnly         bool              `json:"read_only"`
	MaxUses          int               `json:"max_uses"` // 0 = unlimited until expiry; 1 = strict single-use!
	Uses             int               `json:"uses"`
	Revoked          bool              `json:"revoked"`
	CreatedAt        time.Time         `json:"created_at"`
	ExpiresAt        time.Time         `json:"expires_at"`
}

// JITMintRequest requests a short-lived, ticket-bound, optionally single-use JIT token.
type JITMintRequest struct {
	Subject          string            `json:"sub"`
	TicketID         string            `json:"ticket_id,omitempty"`
	Reason           string            `json:"reason,omitempty"`
	TTLSeconds       int               `json:"ttl_seconds,omitempty"`
	MaxUses          int               `json:"max_uses,omitempty"`
	Scopes           []string          `json:"scopes,omitempty"`
	ReadOnly         bool              `json:"read_only,omitempty"`
	MaxRows          int               `json:"max_rows,omitempty"`
	AllowedDatabases []string          `json:"allowed_databases,omitempty"`
	Attributes       map[string]string `json:"attributes,omitempty"`
}

type jitStore struct {
	mu      sync.Mutex
	records map[string]*JITTokenRecord
}

func newJITStore() *jitStore {
	return &jitStore{records: make(map[string]*JITTokenRecord)}
}

func (s *jitStore) register(rec *JITTokenRecord) {
	s.mu.Lock()
	s.records[rec.TokenID] = rec
	s.mu.Unlock()
}

// consume enforces revocation and atomic max_uses bounds for any registered JIT token ID.
func (s *jitStore) consume(jti string, now time.Time) error {
	if jti == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[jti]
	if !ok {
		return nil // Standard non-JIT JWT
	}
	if rec.Revoked || now.After(rec.ExpiresAt) {
		return ErrTokenExhaustedOrRevoked
	}
	if rec.MaxUses > 0 && rec.Uses >= rec.MaxUses {
		return ErrTokenExhaustedOrRevoked
	}
	rec.Uses++
	return nil
}

func (s *jitStore) revoke(jti string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[jti]
	if !ok {
		return false
	}
	rec.Revoked = true
	return true
}

func (s *jitStore) list() []JITTokenRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]JITTokenRecord, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, *r)
	}
	return out
}

// MintJITToken mints a time-boxed, ticket-audited, optionally single-use break-glass token.
func (a *Authenticator) MintJITToken(issuedBy string, req JITMintRequest) (string, JITTokenRecord, error) {
	if !a.cfg.JIT.Enabled {
		return "", JITTokenRecord{}, errors.New("JIT break-glass token minting is disabled")
	}
	if a.cfg.JIT.RequireTicketID && req.TicketID == "" {
		return "", JITTokenRecord{}, errors.New("ticket_id is required when auth.jit.require_ticket_id=true")
	}
	if req.Subject == "" {
		return "", JITTokenRecord{}, errors.New("sub is required for JIT token")
	}
	defTTL := a.cfg.JIT.DefaultTTL
	if defTTL <= 0 {
		defTTL = 5 * time.Minute
	}
	maxTTL := a.cfg.JIT.MaxTTL
	if maxTTL <= 0 {
		maxTTL = time.Hour
	}
	ttl := defTTL
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl > maxTTL {
		return "", JITTokenRecord{}, fmt.Errorf("requested ttl %s exceeds auth.jit.max_ttl %s", ttl, maxTTL)
	}
	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = []string{ScopeQueryRead}
	}
	attrs := cloneStringMap(req.Attributes)
	if attrs == nil {
		attrs = map[string]string{}
	}
	if req.TicketID != "" {
		attrs["ticket_id"] = req.TicketID
	}
	attrs["jit_issued_by"] = issuedBy

	now := a.nowFunc().UTC()
	exp := now.Add(ttl)
	claims := Claims{
		Subject:          req.Subject,
		IssuedAt:         now.Unix(),
		ExpiresAt:        exp.Unix(),
		Scopes:           scopes,
		ReadOnly:         req.ReadOnly,
		MaxRows:          req.MaxRows,
		Attributes:       attrs,
		AllowedDatabases: append([]string(nil), req.AllowedDatabases...),
	}
	// Ensure deterministic JTI so we can register it before returning!
	if claims.TokenID == "" {
		claims.TokenID = fmt.Sprintf("jit_%d_%s", now.UnixNano(), req.Subject)
	}
	tok, err := a.MintToken("", claims)
	if err != nil {
		return "", JITTokenRecord{}, err
	}
	rec := JITTokenRecord{
		TokenID:          claims.TokenID,
		Subject:          req.Subject,
		IssuedBy:         issuedBy,
		TicketID:         req.TicketID,
		Reason:           req.Reason,
		Scopes:           scopes,
		AllowedDatabases: claims.AllowedDatabases,
		Attributes:       attrs,
		ReadOnly:         req.ReadOnly,
		MaxUses:          req.MaxUses,
		CreatedAt:        now,
		ExpiresAt:        exp,
	}
	a.jit.register(&rec)
	return tok, rec, nil
}

// RevokeJITToken immediately invalidates a minted JIT token by its jti.
func (a *Authenticator) RevokeJITToken(jti string) bool {
	return a.jit.revoke(jti)
}

// ListJITTokens returns minted JIT token records for audit visibility.
func (a *Authenticator) ListJITTokens() []JITTokenRecord {
	return a.jit.list()
}
