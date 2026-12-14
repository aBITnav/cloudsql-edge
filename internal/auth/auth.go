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
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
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
	ScopeAdmin      = "admin"
)

var (
	ErrMissingCredentials = errors.New("missing authentication credentials")
	ErrInvalidToken       = errors.New("invalid authentication token")
	ErrExpiredToken       = errors.New("authentication token has expired")
	ErrTokenNotYetValid   = errors.New("authentication token is not yet valid")
	ErrUntrustedPrincipal = errors.New("authenticated principal is not authorized")
)

// Principal represents an authenticated caller and its effective security guardrails.
type Principal struct {
	Subject      string   `json:"sub"`
	AuthMethod   string   `json:"auth_method"` // "hmac_jwt", "google_oidc", "api_key", "insecure_dev"
	KeyID        string   `json:"kid,omitempty"`
	TokenID      string   `json:"jti,omitempty"`
	Scopes       []string `json:"scopes"`
	ReadOnly     bool     `json:"read_only"`
	MaxRows      int      `json:"max_rows,omitempty"`
	TimeoutMS    int      `json:"timeout_ms,omitempty"`
	RateLimitRPS float64  `json:"rate_limit_rps,omitempty"`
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
	Issuer       string   `json:"iss,omitempty"`
	Subject      string   `json:"sub"`
	TokenID      string   `json:"jti,omitempty"`
	IssuedAt     int64    `json:"iat"`
	NotBefore    int64    `json:"nbf,omitempty"`
	ExpiresAt    int64    `json:"exp"`
	Scopes       []string `json:"scopes"`
	ReadOnly     bool     `json:"read_only,omitempty"`
	MaxRows      int      `json:"max_rows,omitempty"`
	TimeoutMS    int      `json:"timeout_ms,omitempty"`
	RateLimitRPS float64  `json:"rate_limit_rps,omitempty"`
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
	rateLimitRPS float64
}

// Authenticator verifies incoming credentials across HMAC JWTs, Google OIDC, and static API keys.
type Authenticator struct {
	cfg       config.AuthConfig
	keysByID  map[string][]byte
	ordered   []config.SigningKey
	apiKeys   []hashedAPIKey
	oidcVal   OIDCValidator
	nowFunc   func() time.Time
}

// NewAuthenticator creates an Authenticator from config.
func NewAuthenticator(cfg config.AuthConfig, oidcVal OIDCValidator) (*Authenticator, error) {
	if oidcVal == nil {
		oidcVal = defaultOIDCValidator{}
	}
	a := &Authenticator{
		cfg:      cfg,
		keysByID: make(map[string][]byte, len(cfg.SigningKeys)),
		ordered:  append([]config.SigningKey(nil), cfg.SigningKeys...),
		oidcVal:  oidcVal,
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
			rateLimitRPS: ak.RateLimitPS,
		})
	}
	return a, nil
}

// MintToken creates a signed HS256 edge JWT using the specified keyID (or the first configured key).
func (a *Authenticator) MintToken(keyID string, claims Claims) (string, error) {
	if len(a.ordered) == 0 {
		return "", errors.New("no signing_keys configured")
	}
	if keyID == "" {
		keyID = a.ordered[0].KeyID
	}
	secret, ok := a.keysByID[keyID]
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

// AuthenticateRequest extracts and validates credentials from an HTTP request.
func (a *Authenticator) AuthenticateRequest(ctx context.Context, r *http.Request) (Principal, error) {
	token := ExtractToken(r)
	if token == "" {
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
					RateLimitRPS: k.rateLimitRPS,
				}, nil
			}
		}
	}

	// 2. Check JWT-shaped tokens (3 dot-separated base64url segments).
	parts := strings.Split(rawToken, ".")
	if len(parts) == 3 {
		hdr, err := decodeJWTHeader(parts[0])
		if err == nil {
			if hdr.Alg == "HS256" && len(a.keysByID) > 0 {
				return a.verifyHMACJWT(parts, hdr)
			}
			if hdr.Alg == "RS256" && a.cfg.OIDC.Enabled {
				return a.verifyGoogleOIDC(ctx, rawToken)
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

	return Principal{
		Subject:      claims.Subject,
		AuthMethod:   "hmac_jwt",
		KeyID:        matchedKID,
		TokenID:      claims.TokenID,
		Scopes:       append([]string(nil), claims.Scopes...),
		ReadOnly:     claims.ReadOnly,
		MaxRows:      claims.MaxRows,
		TimeoutMS:    claims.TimeoutMS,
		RateLimitRPS: claims.RateLimitRPS,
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
	return Principal{
		Subject:    sub,
		AuthMethod: "google_oidc",
		Scopes:     append([]string(nil), scopes...),
		ReadOnly:   a.cfg.OIDC.DefaultReadOnly,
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
