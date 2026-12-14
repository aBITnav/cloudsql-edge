package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// JWKSVerifier cryptographically verifies RS256 & ES256 JWTs issued by AWS Cognito, AWS ALB,
// Azure Entra ID, Auth0, Okta, or GitHub Actions OIDC, mapping verified claims into RLS attributes.
type JWKSVerifier struct {
	cfg    config.JWKSProviderConfig
	client *http.Client

	mu        sync.RWMutex
	rsaKeys   map[string]*rsa.PublicKey
	ecKeys    map[string]*ecdsa.PublicKey
	fetchedAt time.Time
}

// NewJWKSVerifier creates a generic multi-cloud OIDC/JWKS verifier.
func NewJWKSVerifier(cfg config.JWKSProviderConfig, client *http.Client) *JWKSVerifier {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &JWKSVerifier{
		cfg:     cfg,
		client:  client,
		rsaKeys: make(map[string]*rsa.PublicKey),
		ecKeys:  make(map[string]*ecdsa.PublicKey),
	}
}

// RegisterStaticKey registers a test/pinned RSA or ECDSA public key by kid (useful for offline tests or pinned keys).
func (v *JWKSVerifier) RegisterStaticKey(kid string, pub any) {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch k := pub.(type) {
	case *rsa.PublicKey:
		v.rsaKeys[kid] = k
	case *ecdsa.PublicKey:
		v.ecKeys[kid] = k
	}
	v.fetchedAt = time.Now()
}

// Verify validates an RS256 or ES256 JWT against this provider's issuer, audience, expiry, and JWKS keys.
func (v *JWKSVerifier) Verify(ctx context.Context, rawToken string) (Principal, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return Principal{}, errors.New("malformed JWT")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Principal{}, errors.New("invalid JWT header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return Principal{}, err
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return Principal{}, fmt.Errorf("unsupported JWKS alg %q", hdr.Alg)
	}

	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, errors.New("invalid JWT payload")
	}
	var claims map[string]any
	if err := json.Unmarshal(payBytes, &claims); err != nil {
		return Principal{}, err
	}

	// Fast issuer check before hitting remote JWKS so multi-provider routing only verifies the matching issuer.
	if v.cfg.Issuer != "" {
		iss, _ := claims["iss"].(string)
		if !strings.EqualFold(strings.TrimRight(iss, "/"), strings.TrimRight(v.cfg.Issuer, "/")) {
			return Principal{}, fmt.Errorf("issuer mismatch: got %q want %q", iss, v.cfg.Issuer)
		}
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Principal{}, errors.New("invalid JWT signature")
	}

	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))

	if err := v.verifySignature(ctx, hdr.Alg, hdr.Kid, digest[:], sigBytes); err != nil {
		return Principal{}, err
	}

	now := time.Now().Unix()
	if exp, ok := claimInt64(claims["exp"]); !ok || now >= exp+30 {
		return Principal{}, errors.New("JWKS token expired")
	}
	if nbf, ok := claimInt64(claims["nbf"]); ok && now < nbf-30 {
		return Principal{}, errors.New("JWKS token not yet valid")
	}
	if v.cfg.Audience != "" && !audMatches(claims["aud"], v.cfg.Audience) {
		return Principal{}, errors.New("JWKS audience mismatch")
	}

	sub, _ := claims["sub"].(string)
	email, _ := claims["email"].(string)
	if email == "" {
		email, _ = claims["preferred_username"].(string)
	}
	if email == "" {
		email, _ = claims["upn"].(string)
	}
	if len(v.cfg.AllowedDomains) > 0 && !domainAllowed(email, v.cfg.AllowedDomains) {
		return Principal{}, fmt.Errorf("email domain not allowed for provider %q", v.cfg.Name)
	}

	attrs := map[string]string{
		"auth_provider": v.cfg.Name,
	}
	if email != "" {
		attrs["email"] = email
	}
	// Built-in standard tenant claim extraction (Azure Entra `tid`, AWS Cognito `custom:tenant_id`, generic `tenant_id`)
	for _, k := range []string{"tenant_id", "tid", "custom:tenant_id", "org_id"} {
		if val, ok := claims[k].(string); ok && val != "" {
			if _, exists := attrs["tenant_id"]; !exists {
				attrs["tenant_id"] = val
			}
		}
	}
	for src, dst := range v.cfg.ClaimMapping {
		if val, ok := claims[src]; ok {
			attrs[dst] = fmt.Sprint(val)
		}
	}

	scopes := append([]string(nil), v.cfg.DefaultScopes...)
	if len(scopes) == 0 {
		scopes = []string{ScopeQueryRead, ScopeMCP}
	}
	if sub == "" {
		sub = email
	}

	return Principal{
		Subject:    sub,
		AuthMethod: "jwks:" + v.cfg.Name,
		Scopes:     scopes,
		ReadOnly:   v.cfg.DefaultReadOnly,
		Attributes: attrs,
	}, nil
}

func (v *JWKSVerifier) verifySignature(ctx context.Context, alg, kid string, digest, sig []byte) error {
	if err := v.ensureKeys(ctx, kid); err != nil {
		return err
	}
	v.mu.RLock()
	defer v.mu.RUnlock()

	if alg == "RS256" {
		pub := v.rsaKeys[kid]
		if pub == nil && kid == "" {
			for _, k := range v.rsaKeys {
				pub = k
				break
			}
		}
		if pub == nil {
			return fmt.Errorf("RSA key %q not found in JWKS", kid)
		}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig)
	}

	pub := v.ecKeys[kid]
	if pub == nil && kid == "" {
		for _, k := range v.ecKeys {
			pub = k
			break
		}
	}
	if pub == nil {
		return fmt.Errorf("ECDSA key %q not found in JWKS", kid)
	}
	if len(sig) != 64 {
		return errors.New("invalid ES256 signature length")
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest, r, s) {
		return errors.New("invalid ES256 signature")
	}
	return nil
}

func (v *JWKSVerifier) ensureKeys(ctx context.Context, kid string) error {
	v.mu.RLock()
	_, hasRSA := v.rsaKeys[kid]
	_, hasEC := v.ecKeys[kid]
	fresh := time.Since(v.fetchedAt) < 15*time.Minute
	v.mu.RUnlock()
	if (hasRSA || hasEC) && fresh {
		return nil
	}
	if v.cfg.JWKSURL == "" {
		if hasRSA || hasEC {
			return nil
		}
		return errors.New("jwks_url is not configured")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch JWKS %q: %w", v.cfg.JWKSURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}
	var body struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			N   string `json:"n"`
			E   string `json:"e"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return err
	}
	newRSA := make(map[string]*rsa.PublicKey)
	newEC := make(map[string]*ecdsa.PublicKey)
	for _, k := range body.Keys {
		switch k.Kty {
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 == nil && err2 == nil && len(nb) > 0 && len(eb) > 0 {
				eInt := int(new(big.Int).SetBytes(eb).Int64())
				newRSA[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: eInt}
			}
		case "EC":
			if k.Crv == "P-256" {
				xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
				yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
				if err1 == nil && err2 == nil {
					newEC[k.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
				}
			}
		}
	}
	v.mu.Lock()
	for id, pk := range newRSA {
		v.rsaKeys[id] = pk
	}
	for id, pk := range newEC {
		v.ecKeys[id] = pk
	}
	v.fetchedAt = time.Now()
	v.mu.Unlock()
	return nil
}

// SignRS256TestJWT signs an RS256 JWT (for multi-cloud AWS Cognito / Azure Entra ID tests).
func SignRS256TestJWT(priv *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	pay, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func audMatches(raw any, want string) bool {
	switch v := raw.(type) {
	case string:
		return v == want
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func domainAllowed(email string, domains []string) bool {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(email)), "@")
	if len(parts) != 2 {
		return false
	}
	for _, d := range domains {
		if strings.EqualFold(parts[1], strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "@")) {
			return true
		}
	}
	return false
}

func claimInt64(raw any) (int64, bool) {
	switch n := raw.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		v, err := n.Int64()
		return v, err == nil
	}
	return 0, false
}
