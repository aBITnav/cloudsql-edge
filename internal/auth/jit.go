package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/sharedstate"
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
	MaxUses          int               `json:"max_uses"` // 0 = unlimited until expiry; 1 = strict single-use
	Uses             int64             `json:"uses"`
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

const jitStoreTimeout = 2 * time.Second

func jitUseKey(jti string) string { return "jit:use:" + jti }
func jitRevKey(jti string) string { return "jit:rev:" + jti }
func jitRecKey(jti string) string { return "jit:rec:" + jti }

// SetSharedStore attaches the cross-replica store used for JIT use counting & revocation.
func (a *Authenticator) SetSharedStore(s sharedstate.Store) {
	if s == nil {
		return
	}
	a.mu.Lock()
	a.shared = s
	a.mu.Unlock()
}

func (a *Authenticator) sharedStore() sharedstate.Store {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.shared
}

// consumeJIT enforces revocation and max_uses for JIT tokens. The use limit is carried in the SIGNED
// token claims (not looked up in a local registry), so a replica that never saw the mint still enforces it.
// It fails closed: if the shared store is unreachable, the JIT token is rejected.
func (a *Authenticator) consumeJIT(claims Claims, now time.Time) error {
	if !claims.JIT {
		return nil
	}
	if claims.TokenID == "" {
		return ErrTokenExhaustedOrRevoked
	}
	store := a.sharedStore()
	ctx, cancel := context.WithTimeout(context.Background(), jitStoreTimeout)
	defer cancel()

	if _, revoked, err := store.Get(ctx, jitRevKey(claims.TokenID)); err != nil {
		return fmt.Errorf("%w: shared state unavailable: %v", ErrTokenExhaustedOrRevoked, err)
	} else if revoked {
		return ErrTokenExhaustedOrRevoked
	}
	if claims.JITMaxUses > 0 {
		ttl := time.Until(time.Unix(claims.ExpiresAt, 0)) + time.Minute
		if ttl < time.Minute {
			ttl = time.Minute
		}
		n, err := store.IncrBy(ctx, jitUseKey(claims.TokenID), 1, ttl)
		if err != nil {
			return fmt.Errorf("%w: shared state unavailable: %v", ErrTokenExhaustedOrRevoked, err)
		}
		if n > int64(claims.JITMaxUses) {
			return ErrTokenExhaustedOrRevoked
		}
	}
	return nil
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
	if req.MaxUses < 0 {
		return "", JITTokenRecord{}, errors.New("max_uses must be >= 0")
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
	// A JIT token may never grant admin (it could otherwise mint further JIT tokens).
	for _, sc := range scopes {
		if sc == ScopeAdmin || sc == "*" {
			return "", JITTokenRecord{}, errors.New("JIT tokens cannot carry the admin scope")
		}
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
		TokenID:          "jit_" + newTokenID(),
		JIT:              true,
		JITMaxUses:       req.MaxUses,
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
	ctx, cancel := context.WithTimeout(context.Background(), jitStoreTimeout)
	defer cancel()
	raw, _ := json.Marshal(rec)
	if err := a.sharedStore().Set(ctx, jitRecKey(rec.TokenID), string(raw), ttl+time.Minute); err != nil {
		return "", JITTokenRecord{}, fmt.Errorf("record JIT token in shared state: %w", err)
	}
	return tok, rec, nil
}

// RevokeJITToken immediately invalidates a minted JIT token (on every replica sharing the store).
func (a *Authenticator) RevokeJITToken(jti string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), jitStoreTimeout)
	defer cancel()
	store := a.sharedStore()
	raw, ok, err := store.Get(ctx, jitRecKey(jti))
	if err != nil || !ok {
		return false
	}
	var rec JITTokenRecord
	ttl := time.Hour
	if json.Unmarshal([]byte(raw), &rec) == nil {
		if d := time.Until(rec.ExpiresAt) + time.Minute; d > 0 {
			ttl = d
		}
	}
	return store.Set(ctx, jitRevKey(jti), "1", ttl) == nil
}

// ListJITTokens returns live JIT token records (with shared use counts) for audit visibility.
func (a *Authenticator) ListJITTokens() []JITTokenRecord {
	ctx, cancel := context.WithTimeout(context.Background(), jitStoreTimeout)
	defer cancel()
	store := a.sharedStore()
	keys, err := store.Keys(ctx, "jit:rec:", 500)
	if err != nil {
		return nil
	}
	out := make([]JITTokenRecord, 0, len(keys))
	for _, k := range keys {
		raw, ok, err := store.Get(ctx, k)
		if err != nil || !ok {
			continue
		}
		var rec JITTokenRecord
		if json.Unmarshal([]byte(raw), &rec) != nil {
			continue
		}
		jti := strings.TrimPrefix(k, "jit:rec:")
		if v, ok, _ := store.Get(ctx, jitUseKey(jti)); ok {
			rec.Uses, _ = strconv.ParseInt(v, 10, 64)
		}
		if _, revoked, _ := store.Get(ctx, jitRevKey(jti)); revoked {
			rec.Revoked = true
		}
		out = append(out, rec)
	}
	return out
}
