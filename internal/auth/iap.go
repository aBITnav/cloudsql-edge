package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

const (
	defaultIAPJWKSURL = "https://www.gstatic.com/iap/verify/public_key-jwk"
	iapIssuer         = "https://cloud.google.com/iap"
	iapHeaderName     = "X-Goog-IAP-JWT-Assertion"
)

// IAPKeySource supplies ECDSA P-256 public keys indexed by JWK kid.
type IAPKeySource interface {
	Keys(ctx context.Context) (map[string]*ecdsa.PublicKey, error)
}

// HTTPJWKSKeySource fetches and caches Google's official IAP JWK set.
type HTTPJWKSKeySource struct {
	url    string
	client *http.Client

	mu        sync.RWMutex
	keys      map[string]*ecdsa.PublicKey
	fetchedAt time.Time
	ttl       time.Duration
}

// NewHTTPJWKSKeySource creates a caching IAP JWKS fetcher.
func NewHTTPJWKSKeySource(url string, client *http.Client) *HTTPJWKSKeySource {
	if strings.TrimSpace(url) == "" {
		url = defaultIAPJWKSURL
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &HTTPJWKSKeySource{
		url:    url,
		client: client,
		ttl:    15 * time.Minute,
	}
}

func (s *HTTPJWKSKeySource) Keys(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	s.mu.RLock()
	if len(s.keys) > 0 && time.Since(s.fetchedAt) < s.ttl {
		cp := s.keys
		s.mu.RUnlock()
		return cp, nil
	}
	s.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch IAP JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("IAP JWKS endpoint returned HTTP %d", resp.StatusCode)
	}
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, fmt.Errorf("decode IAP JWKS: %w", err)
	}
	out := make(map[string]*ecdsa.PublicKey, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" || k.Kid == "" {
			continue
		}
		xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
		yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil {
			continue
		}
		out[k.Kid] = &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}
	}
	s.mu.Lock()
	s.keys = out
	s.fetchedAt = time.Now()
	s.mu.Unlock()
	return out, nil
}

// StaticIAPKeySource serves static ECDSA P-256 public keys (for deterministic unit tests & pinned keys).
type StaticIAPKeySource map[string]*ecdsa.PublicKey

func (s StaticIAPKeySource) Keys(context.Context) (map[string]*ecdsa.PublicKey, error) {
	return s, nil
}

// IAPVerifier cryptographically validates Google Cloud Identity-Aware Proxy (IAP) ES256 JWTs
// and maps verified Google identity claims into Cloud SQL RLS session attributes.
type IAPVerifier struct {
	cfg     config.IAPConfig
	source  IAPKeySource
	nowFunc func() time.Time
}

// NewIAPVerifier constructs an IAP ES256 JWT verifier.
func NewIAPVerifier(cfg config.IAPConfig, source IAPKeySource) *IAPVerifier {
	if source == nil {
		source = NewHTTPJWKSKeySource(cfg.JWKSURL, nil)
	}
	return &IAPVerifier{
		cfg:     cfg,
		source:  source,
		nowFunc: time.Now,
	}
}

type iapClaims struct {
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	Subject  string `json:"sub"`
	Email    string `json:"email"`
	HD       string `json:"hd"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

// Verify validates the raw X-Goog-IAP-JWT-Assertion ES256 token and returns an authenticated Principal.
func (v *IAPVerifier) Verify(ctx context.Context, rawToken string) (Principal, error) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 {
		return Principal{}, ErrInvalidToken
	}
	hdr, err := decodeJWTHeader(parts[0])
	if err != nil || hdr.Alg != "ES256" || hdr.Kid == "" {
		return Principal{}, ErrInvalidToken
	}

	keys, err := v.source.Keys(ctx)
	if err != nil {
		return Principal{}, fmt.Errorf("resolve IAP keys: %w", err)
	}
	pub, ok := keys[hdr.Kid]
	if !ok || pub == nil {
		return Principal{}, ErrInvalidToken
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != 64 {
		return Principal{}, ErrInvalidToken
	}
	rInt := new(big.Int).SetBytes(sigBytes[:32])
	sInt := new(big.Int).SetBytes(sigBytes[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], rInt, sInt) {
		return Principal{}, ErrInvalidToken
	}

	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, ErrInvalidToken
	}
	var claims iapClaims
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return Principal{}, ErrInvalidToken
	}
	if claims.Issuer != iapIssuer {
		return Principal{}, ErrInvalidToken
	}
	if v.cfg.Audience != "" && claims.Audience != v.cfg.Audience {
		return Principal{}, ErrInvalidAudience
	}
	now := v.nowFunc().UTC().Unix()
	const skew = 30
	if claims.Expires == 0 || now > claims.Expires+skew {
		return Principal{}, ErrExpiredToken
	}
	if claims.IssuedAt > now+skew {
		return Principal{}, ErrTokenNotYetValid
	}

	email := strings.ToLower(strings.TrimSpace(claims.Email))
	domain := strings.ToLower(strings.TrimSpace(claims.HD))
	if domain == "" && strings.Contains(email, "@") {
		domain = email[strings.LastIndex(email, "@")+1:]
	}
	if len(v.cfg.AllowedDomains) > 0 && !slices.Contains(v.cfg.AllowedDomains, domain) {
		return Principal{}, ErrUntrustedPrincipal
	}

	attrs := map[string]string{
		"email":  email,
		"iap_sub": claims.Subject,
	}
	if domain != "" {
		attrs["hd"] = domain
		attrs["tenant_id"] = domain
	}
	for dstKey, srcClaim := range v.cfg.ClaimMapping {
		switch srcClaim {
		case "email":
			attrs[dstKey] = email
		case "sub":
			attrs[dstKey] = claims.Subject
		case "hd":
			if domain != "" {
				attrs[dstKey] = domain
			}
		}
	}

	scopes := v.cfg.DefaultScopes
	if len(scopes) == 0 {
		scopes = []string{ScopeQueryRead, ScopeQueryWrite, ScopeTx, ScopeMCP}
	}
	sub := email
	if sub == "" {
		sub = claims.Subject
	}
	return Principal{
		Subject:    sub,
		Audience:   claims.Audience,
		AuthMethod: "google_iap",
		KeyID:      hdr.Kid,
		Scopes:     append([]string(nil), scopes...),
		ReadOnly:   v.cfg.DefaultReadOnly,
		Attributes: attrs,
	}, nil
}

// SignES256IAPToken signs a standards-compliant ES256 IAP JWT using a P-256 private key (useful for tests & tooling).
func SignES256IAPToken(priv *ecdsa.PrivateKey, kid, aud, sub, email, hd string, ttl time.Duration) (string, error) {
	if priv == nil {
		return "", errors.New("private key required")
	}
	now := time.Now().UTC()
	hdrBytes, _ := json.Marshal(jwtHeader{Alg: "ES256", Typ: "JWT", Kid: kid})
	payBytes, _ := json.Marshal(iapClaims{
		Issuer:   iapIssuer,
		Audience: aud,
		Subject:  sub,
		Email:    email,
		HD:       hd,
		IssuedAt: now.Unix(),
		Expires:  now.Add(ttl).Unix(),
	})
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(hdrBytes) + "." + enc.EncodeToString(payBytes)
	digest := sha256.Sum256([]byte(signingInput))
	rInt, sInt, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", err
	}
	var sig [64]byte
	rBytes := rInt.Bytes()
	sBytes := sInt.Bytes()
	copy(sig[32-len(rBytes):32], rBytes)
	copy(sig[64-len(sBytes):64], sBytes)
	return signingInput + "." + enc.EncodeToString(sig[:]), nil
}
