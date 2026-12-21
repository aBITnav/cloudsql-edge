package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/sharedstate"
	"github.com/google/uuid"
	"google.golang.org/api/idtoken"
)

// Standard authorization scopes.
const (
	ScopeQueryRead  = "query:read"
	ScopeQueryWrite = "query:write"
	ScopeTx         = "tx"
	ScopeWS         = "ws"
	ScopeMCP        = "mcp"
	ScopeAdvisor    = "advisor"
	ScopeApprove    = "approve"
	ScopeAdmin      = "admin"
)

var (
	ErrMissingCredentials = errors.New("missing authentication credentials")
	ErrInvalidToken       = errors.New("invalid authentication token")
	ErrExpiredToken       = errors.New("authentication token has expired")
	ErrTokenNotYetValid   = errors.New("authentication token is not yet valid")
	ErrUntrustedPrincipal = errors.New("authenticated principal is not authorized")
	ErrInvalidAudience    = errors.New("token audience/resource indicator does not match this server (RFC 8707)")
)

// Principal represents an authenticated caller and its effective security guardrails.
type Principal struct {
	Subject          string            `json:"sub"`
	Audience         string            `json:"aud,omitempty"` // RFC 8707 resource indicator / audience
	AuthMethod       string            `json:"auth_method"`   // "hmac_jwt", "google_oidc", "api_key", "insecure_dev"
	KeyID        string            `json:"kid,omitempty"`
	TokenID      string            `json:"jti,omitempty"`
	Scopes       []string          `json:"scopes"`
	ReadOnly     bool              `json:"read_only"`
	MaxRows      int               `json:"max_rows,omitempty"`
	TimeoutMS    int               `json:"timeout_ms,omitempty"`
	RateLimitRPS     float64           `json:"rate_limit_rps,omitempty"`
	Attributes       map[string]string `json:"attrs,omitempty"`             // Signed multi-tenant claims for RLS & authenticated params
	AllowedDatabases []string          `json:"allowed_databases,omitempty"` // Optional multi-DB routing allowlist
}

// CanAccessDatabase verifies whether the principal may target a named database profile.
func (p Principal) CanAccessDatabase(name string) bool {
	if name == "" || name == "default" || len(p.AllowedDatabases) == 0 {
		return true
	}
	return slices.Contains(p.AllowedDatabases, "*") || slices.Contains(p.AllowedDatabases, name)
}

// ClaimValue resolves a claim expression such as "sub", "tenant_id", "claim.tenant_id", or "claim:tenant_id".
func (p Principal) ClaimValue(expr string) (string, bool) {
	key := strings.TrimSpace(expr)
	key = strings.TrimPrefix(key, "claim.")
	key = strings.TrimPrefix(key, "claim:")
	key = strings.TrimPrefix(key, "${claim.")
	key = strings.TrimSuffix(key, "}")
	switch key {
	case "sub", "subject":
		return p.Subject, p.Subject != ""
	case "auth_method":
		return p.AuthMethod, p.AuthMethod != ""
	case "kid":
		return p.KeyID, p.KeyID != ""
	case "jti":
		return p.TokenID, p.TokenID != ""
	default:
		if p.Attributes == nil {
			return "", false
		}
		v, ok := p.Attributes[key]
		return v, ok && v != ""
	}
}

// ResolveRLSSessionVars resolves configured RLS session variable templates against verified Principal claims.
func (p Principal) ResolveRLSSessionVars(cfg config.RLSConfig) (map[string]string, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	for _, reqClaim := range cfg.RequireClaims {
		if _, ok := p.ClaimValue(reqClaim); !ok {
			return nil, fmt.Errorf("missing required RLS claim %q on authenticated principal %q", reqClaim, p.Subject)
		}
	}
	out := make(map[string]string, len(cfg.SessionVars))
	for varName, tmpl := range cfg.SessionVars {
		if strings.HasPrefix(tmpl, "${claim.") && strings.HasSuffix(tmpl, "}") {
			val, ok := p.ClaimValue(tmpl)
			if !ok {
				continue
			}
			out[varName] = val
		} else {
			out[varName] = tmpl
		}
	}
	return out, nil
}

// HasScope returns true if the principal carries the given scope or ScopeAdmin.
func (p Principal) HasScope(scope string) bool {
	if slices.Contains(p.Scopes, ScopeAdmin) || slices.Contains(p.Scopes, "*") {
		return true
	}
	return slices.Contains(p.Scopes, scope)
}

// Claims is the JWT payload for cloudsql-edge HS256 scoped edge tokens.
type Claims struct {
	Issuer           string            `json:"iss,omitempty"`
	Subject          string            `json:"sub"`
	Audience         string            `json:"aud,omitempty"` // RFC 8707 resource indicator / target MCP resource URI
	TokenID          string            `json:"jti,omitempty"`
	IssuedAt     int64             `json:"iat"`
	NotBefore    int64             `json:"nbf,omitempty"`
	ExpiresAt    int64             `json:"exp"`
	Scopes       []string          `json:"scopes"`
	ReadOnly     bool              `json:"read_only,omitempty"`
	MaxRows      int               `json:"max_rows,omitempty"`
	TimeoutMS    int               `json:"timeout_ms,omitempty"`
	RateLimitRPS     float64           `json:"rate_limit_rps,omitempty"`
	Attributes       map[string]string `json:"attrs,omitempty"`
	AllowedDatabases []string          `json:"allowed_databases,omitempty"`
	JIT              bool              `json:"jit,omitempty"`          // JIT break-glass token (revocable via shared state)
	JITMaxUses       int               `json:"jit_max_uses,omitempty"` // signed use limit enforced across replicas
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

// OIDCValidator abstracts Google ID token validation for testability.
type OIDCValidator interface {
	Validate(ctx context.Context, idToken string, audience string) (*idtoken.Payload, error)
}

type defaultOIDCValidator struct{}

func (defaultOIDCValidator) Validate(ctx context.Context, rawToken string, audience string) (*idtoken.Payload, error) {
	return idtoken.Validate(ctx, rawToken, audience)
}

type hashedAPIKey struct {
	name         string
	hash         [32]byte
	scopes       []string
	readOnly     bool
	maxRows      int
	timeoutMS    int
	rateLimitRPS     float64
	attributes       map[string]string
	allowedDatabases []string
}

// Authenticator verifies incoming credentials across HMAC JWTs, Google OIDC, Cloud IAP ES256, multi-cloud JWKS (AWS Cognito/ALB, Azure Entra ID), and static API keys.
type Authenticator struct {
	cfg      config.AuthConfig
	mu       sync.RWMutex
	keysByID map[string][]byte
	ordered  []config.SigningKey
	apiKeys  []hashedAPIKey
	oidcVal  OIDCValidator
	iapVal   *IAPVerifier
	jwksVals []*JWKSVerifier
	shared   sharedstate.Store
	nowFunc  func() time.Time
}

// NewAuthenticator creates an Authenticator from config.
func NewAuthenticator(cfg config.AuthConfig, oidcVal OIDCValidator) (*Authenticator, error) {
	if oidcVal == nil {
		oidcVal = defaultOIDCValidator{}
	}
	var iapVal *IAPVerifier
	if cfg.IAP.Enabled {
		iapVal = NewIAPVerifier(cfg.IAP, nil)
	}
	jwksVals := make([]*JWKSVerifier, 0, len(cfg.JWKSProviders))
	for _, jp := range cfg.JWKSProviders {
		jwksVals = append(jwksVals, NewJWKSVerifier(jp, nil))
	}
	a := &Authenticator{
		cfg:      cfg,
		keysByID: make(map[string][]byte, len(cfg.SigningKeys)),
		ordered:  append([]config.SigningKey(nil), cfg.SigningKeys...),
		oidcVal:  oidcVal,
		iapVal:   iapVal,
		jwksVals: jwksVals,
		shared:   sharedstate.NewMemory(),
		nowFunc:  time.Now,
	}
	for _, k := range cfg.SigningKeys {
		a.keysByID[k.KeyID] = []byte(k.Secret)
	}
	for _, ak := range cfg.APIKeys {
		var digest [32]byte
		switch {
		case ak.SHA256Hash != "":
			raw, err := hex.DecodeString(strings.TrimSpace(ak.SHA256Hash))
			if err != nil || len(raw) != 32 {
				return nil, fmt.Errorf("invalid sha256_hash for api_key %q", ak.Name)
			}
			copy(digest[:], raw)
		case ak.Key != "":
			digest = sha256.Sum256([]byte(ak.Key))
		default:
			return nil, fmt.Errorf("api_key %q must specify key or sha256_hash", ak.Name)
		}
		scopes := ak.Scopes
		if len(scopes) == 0 {
			scopes = []string{ScopeQueryRead}
		}
		name := ak.Name
		if name == "" {
			name = "api-key"
		}
		a.apiKeys = append(a.apiKeys, hashedAPIKey{
			name:         name,
			hash:         digest,
			scopes:       scopes,
			readOnly:     ak.ReadOnly,
			maxRows:      ak.MaxRows,
			timeoutMS:    ak.TimeoutMS,
			rateLimitRPS:     ak.RateLimitPS,
			attributes:       cloneStringMap(ak.Attributes),
			allowedDatabases: append([]string(nil), ak.AllowedDatabases...),
		})
	}
	return a, nil
}

// SetIAPVerifier overrides the Cloud IAP ES256 verifier (useful for injecting test JWKS keys).
func (a *Authenticator) SetIAPVerifier(v *IAPVerifier) {
	a.mu.Lock()
	a.iapVal = v
	a.mu.Unlock()
}

// AddJWKSVerifier appends a multi-cloud OIDC/JWKS verifier (AWS Cognito, AWS ALB, Azure Entra ID, Okta).
func (a *Authenticator) AddJWKSVerifier(v *JWKSVerifier) {
	if v == nil {
		return
	}
	a.mu.Lock()
	a.jwksVals = append(a.jwksVals, v)
	a.mu.Unlock()
}

// SwapSigningKeys atomically replaces active HMAC signing keys for zero-downtime rotation (SIGHUP / Secret Manager).
func (a *Authenticator) SwapSigningKeys(keys []config.SigningKey) error {
	if len(keys) == 0 {
		return errors.New("at least one signing key is required")
	}
	nextMap := make(map[string][]byte, len(keys))
	for _, k := range keys {
		if k.KeyID == "" || len(k.Secret) < 32 {
			return fmt.Errorf("invalid signing key %q (secret must be >=32 chars)", k.KeyID)
		}
		nextMap[k.KeyID] = []byte(k.Secret)
	}
	a.mu.Lock()
	a.keysByID = nextMap
	a.ordered = append([]config.SigningKey(nil), keys...)
	a.mu.Unlock()
	return nil
}

// RotateSigningKey prepends a new primary signing key while keeping previous keys valid (dual-key grace overlap).
func (a *Authenticator) RotateSigningKey(newKey config.SigningKey, maxRetained int) error {
	if newKey.KeyID == "" || len(newKey.Secret) < 32 {
		return errors.New("rotated signing key must have key_id and >=32 char secret")
	}
	if maxRetained <= 0 {
		maxRetained = 2
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	next := []config.SigningKey{newKey}
	for _, existing := range a.ordered {
		if existing.KeyID == newKey.KeyID {
			continue
		}
		if len(next) >= maxRetained {
			break
		}
		next = append(next, existing)
	}
	nextMap := make(map[string][]byte, len(next))
	for _, k := range next {
		nextMap[k.KeyID] = []byte(k.Secret)
	}
	a.ordered = next
	a.keysByID = nextMap
	return nil
}

// MintToken creates a signed HS256 edge JWT using the specified keyID (or the first configured key).
func (a *Authenticator) MintToken(keyID string, claims Claims) (string, error) {
	a.mu.RLock()
	if len(a.ordered) == 0 {
		a.mu.RUnlock()
		return "", errors.New("no signing_keys configured")
	}
	if keyID == "" {
		keyID = a.ordered[0].KeyID
	}
	secret, ok := a.keysByID[keyID]
	a.mu.RUnlock()
	if !ok {
		return "", fmt.Errorf("unknown signing key_id %q", keyID)
	}
	now := a.nowFunc().UTC()
	if claims.Issuer == "" {
		claims.Issuer = a.cfg.Issuer
	}
	if claims.IssuedAt == 0 {
		claims.IssuedAt = now.Unix()
	}
	if claims.ExpiresAt == 0 {
		claims.ExpiresAt = now.Add(24 * time.Hour).Unix()
	}
	if claims.TokenID == "" {
		claims.TokenID = uuid.NewString()
	}
	if claims.Subject == "" {
		return "", errors.New("claims.sub is required")
	}
	if len(claims.Scopes) == 0 {
		claims.Scopes = []string{ScopeQueryRead}
	}

	hdrBytes, err := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT", Kid: keyID})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(hdrBytes) + "." + enc.EncodeToString(payloadBytes)
	sig := computeHMACSHA256(signingInput, secret)
	return signingInput + "." + enc.EncodeToString(sig), nil
}

// AuthenticateRequest extracts and validates credentials from an HTTP request
// (Bearer / API Key, or Google Cloud IAP X-Goog-IAP-JWT-Assertion).
func (a *Authenticator) AuthenticateRequest(ctx context.Context, r *http.Request) (Principal, error) {
	a.mu.RLock()
	iap := a.iapVal
	a.mu.RUnlock()
	if iap != nil {
		if iapJWT := strings.TrimSpace(r.Header.Get(iapHeaderName)); iapJWT != "" {
			return iap.Verify(ctx, iapJWT)
		}
	}

	token := ExtractToken(r)
	if token == "" {
		// Support AWS Application Load Balancer (ALB) OIDC header out-of-the-box.
		if albJWT := strings.TrimSpace(r.Header.Get("X-Amzn-Oidc-Data")); albJWT != "" {
			return a.AuthenticateToken(ctx, albJWT)
		}
		if a.cfg.AllowInsecureDev {
			return Principal{
				Subject:    "dev-anonymous",
				AuthMethod: "insecure_dev",
				Scopes:     []string{ScopeQueryRead, ScopeQueryWrite, ScopeTx, ScopeWS, ScopeMCP, ScopeAdmin},
			}, nil
		}
		return Principal{}, ErrMissingCredentials
	}
	return a.AuthenticateToken(ctx, token)
}

// AuthenticateToken validates a bearer token or API key.
func (a *Authenticator) AuthenticateToken(ctx context.Context, rawToken string) (Principal, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return Principal{}, ErrMissingCredentials
	}

	// 1. Check static API keys first (constant-time SHA-256 comparison).
	if len(a.apiKeys) > 0 {
		sum := sha256.Sum256([]byte(rawToken))
		for _, k := range a.apiKeys {
			if subtle.ConstantTimeCompare(sum[:], k.hash[:]) == 1 {
				return Principal{
					Subject:      "apikey:" + k.name,
					AuthMethod:   "api_key",
					Scopes:       append([]string(nil), k.scopes...),
					ReadOnly:     k.readOnly,
					MaxRows:      k.maxRows,
					TimeoutMS:    k.timeoutMS,
					RateLimitRPS:     k.rateLimitRPS,
					Attributes:       cloneStringMap(k.attributes),
					AllowedDatabases: append([]string(nil), k.allowedDatabases...),
				}, nil
			}
		}
	}

	// 2. Check JWT-shaped tokens (3 dot-separated base64url segments).
	parts := strings.Split(rawToken, ".")
	if len(parts) == 3 {
		hdr, err := decodeJWTHeader(parts[0])
		if err == nil {
			a.mu.RLock()
			hasKeys := len(a.keysByID) > 0
			a.mu.RUnlock()
			if hdr.Alg == "HS256" && hasKeys {
				return a.verifyHMACJWT(parts, hdr)
			}
			if hdr.Alg == "RS256" || hdr.Alg == "ES256" {
				a.mu.RLock()
				jvals := append([]*JWKSVerifier(nil), a.jwksVals...)
				a.mu.RUnlock()
				for _, jv := range jvals {
					if p, jErr := jv.Verify(ctx, rawToken); jErr == nil {
						return p, nil
					}
				}
				if hdr.Alg == "RS256" && a.cfg.OIDC.Enabled {
					return a.verifyGoogleOIDC(ctx, rawToken)
				}
			}
		}
	}

	// 3. Fallback: if OIDC is enabled and token wasn't matched as HS256, try OIDC directly.
	if a.cfg.OIDC.Enabled && len(parts) == 3 {
		return a.verifyGoogleOIDC(ctx, rawToken)
	}

	return Principal{}, ErrInvalidToken
}

func (a *Authenticator) verifyHMACJWT(parts []string, hdr jwtHeader) (Principal, error) {
	signingInput := parts[0] + "." + parts[1]
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Principal{}, ErrInvalidToken
	}

	var matchedKID string
	verified := false

	a.mu.RLock()
	if hdr.Kid != "" {
		if secret, ok := a.keysByID[hdr.Kid]; ok {
			expected := computeHMACSHA256(signingInput, secret)
			if hmac.Equal(sigBytes, expected) {
				verified = true
				matchedKID = hdr.Kid
			}
		}
	} else {
		// Support tokens without kid during rotation by checking configured keys.
		for _, k := range a.ordered {
			expected := computeHMACSHA256(signingInput, []byte(k.Secret))
			if hmac.Equal(sigBytes, expected) {
				verified = true
				matchedKID = k.KeyID
				break
			}
		}
	}
	a.mu.RUnlock()
	if !verified {
		return Principal{}, ErrInvalidToken
	}

	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, ErrInvalidToken
	}
	var claims Claims
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return Principal{}, ErrInvalidToken
	}

	now := a.nowFunc().UTC().Unix()
	const clockSkewSec = 30
	if claims.ExpiresAt == 0 || now > claims.ExpiresAt+clockSkewSec {
		return Principal{}, ErrExpiredToken
	}
	if claims.NotBefore != 0 && now+clockSkewSec < claims.NotBefore {
		return Principal{}, ErrTokenNotYetValid
	}
	if a.cfg.Issuer != "" && claims.Issuer != "" && claims.Issuer != a.cfg.Issuer {
		return Principal{}, ErrInvalidToken
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return Principal{}, ErrInvalidToken
	}
	if a.cfg.OAuth21.RequireResourceAudience {
		expected := strings.TrimRight(strings.TrimSpace(a.cfg.OAuth21.ResourceURL), "/")
		got := strings.TrimRight(strings.TrimSpace(claims.Audience), "/")
		if expected != "" && got != expected {
			return Principal{}, ErrInvalidAudience
		}
	}

	if err := a.consumeJIT(claims, a.nowFunc().UTC()); err != nil {
		return Principal{}, err
	}

	return Principal{
		Subject:          claims.Subject,
		Audience:         claims.Audience,
		AuthMethod:       "hmac_jwt",
		KeyID:        matchedKID,
		TokenID:      claims.TokenID,
		Scopes:       append([]string(nil), claims.Scopes...),
		ReadOnly:     claims.ReadOnly,
		MaxRows:      claims.MaxRows,
		TimeoutMS:    claims.TimeoutMS,
		RateLimitRPS:     claims.RateLimitRPS,
		Attributes:       cloneStringMap(claims.Attributes),
		AllowedDatabases: append([]string(nil), claims.AllowedDatabases...),
	}, nil
}

func (a *Authenticator) verifyGoogleOIDC(ctx context.Context, rawToken string) (Principal, error) {
	payload, err := a.oidcVal.Validate(ctx, rawToken, a.cfg.OIDC.Audience)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	email, _ := payload.Claims["email"].(string)
	emailVerified, _ := payload.Claims["email_verified"].(bool)
	sub := payload.Subject
	if email != "" {
		if !emailVerified {
			return Principal{}, ErrUntrustedPrincipal
		}
		sub = email
	}
	if !a.isAllowedOIDCIdentity(email) {
		return Principal{}, ErrUntrustedPrincipal
	}

	scopes := a.cfg.OIDC.DefaultScopes
	if len(scopes) == 0 {
		scopes = []string{ScopeQueryRead}
	}
	attrs := make(map[string]string)
	for oidcKey, attrKey := range a.cfg.OIDC.ClaimMapping {
		if raw, ok := payload.Claims[oidcKey]; ok && raw != nil {
			attrs[attrKey] = fmt.Sprint(raw)
		}
	}
	if email != "" {
		if _, exists := attrs["email"]; !exists {
			attrs["email"] = email
		}
	}
	return Principal{
		Subject:    sub,
		AuthMethod: "google_oidc",
		Scopes:     append([]string(nil), scopes...),
		ReadOnly:   a.cfg.OIDC.DefaultReadOnly,
		Attributes: attrs,
	}, nil
}

func (a *Authenticator) isAllowedOIDCIdentity(email string) bool {
	if len(a.cfg.OIDC.AllowedEmails) == 0 && len(a.cfg.OIDC.AllowedDomains) == 0 {
		return true
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return false
	}
	for _, allowed := range a.cfg.OIDC.AllowedEmails {
		if strings.ToLower(strings.TrimSpace(allowed)) == email {
			return true
		}
	}
	if at := strings.LastIndex(email, "@"); at > 0 {
		domain := email[at+1:]
		for _, allowedDomain := range a.cfg.OIDC.AllowedDomains {
			if strings.ToLower(strings.TrimSpace(allowedDomain)) == domain {
				return true
			}
		}
	}
	return false
}

// ExtractToken extracts credentials from Authorization, X-CloudSQL-Edge-Token, or Sec-WebSocket-Protocol.
func ExtractToken(r *http.Request) string {
	if authz := r.Header.Get("Authorization"); authz != "" {
		if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
			return strings.TrimSpace(authz[7:])
		}
	}
	if custom := strings.TrimSpace(r.Header.Get("X-CloudSQL-Edge-Token")); custom != "" {
		return custom
	}
	// Support WebSocket clients (browsers / Cloudflare Workers) that pass token via subprotocol:
	// Sec-WebSocket-Protocol: cloudsql-edge.v1, bearer.<token>
	for _, protoHeader := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, proto := range strings.Split(protoHeader, ",") {
			p := strings.TrimSpace(proto)
			if strings.HasPrefix(p, "bearer.") {
				return strings.TrimSpace(strings.TrimPrefix(p, "bearer."))
			}
		}
	}
	return ""
}

func decodeJWTHeader(seg string) (jwtHeader, error) {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return jwtHeader{}, err
	}
	var hdr jwtHeader
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return jwtHeader{}, err
	}
	return hdr, nil
}

func computeHMACSHA256(message string, secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(message))
	return mac.Sum(nil)
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Context helpers for passing Principal through middleware.
type ctxKey struct{}

// WithPrincipal attaches a Principal to the context.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// PrincipalFromContext retrieves the Principal from context.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}
