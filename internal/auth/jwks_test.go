package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

func TestMultiCloudJWKS_AzureEntraAndAWSCognito(t *testing.T) {
	azureKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	awsKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	azVerifier := NewJWKSVerifier(config.JWKSProviderConfig{
		Name:           "azure-entra",
		Issuer:         "https://login.microsoftonline.com/tenant-azure-1/v2.0",
		Audience:       "api://cloudsql-edge",
		AllowedDomains: []string{"contoso.com"},
		DefaultScopes:  []string{ScopeQueryRead, ScopeMCP},
	}, nil)
	azVerifier.RegisterStaticKey("az-kid-1", &azureKey.PublicKey)

	awsVerifier := NewJWKSVerifier(config.JWKSProviderConfig{
		Name:          "aws-cognito",
		Issuer:        "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_ABC123",
		Audience:      "edge-client-id",
		DefaultScopes: []string{ScopeQueryRead, ScopeQueryWrite, ScopeMCP},
	}, nil)
	awsVerifier.RegisterStaticKey("aws-kid-1", &awsKey.PublicKey)

	authenticator, err := NewAuthenticator(config.AuthConfig{Issuer: "cloudsql-edge"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	authenticator.AddJWKSVerifier(azVerifier)
	authenticator.AddJWKSVerifier(awsVerifier)

	// 1. Azure Entra ID JWT with `tid` auto-mapped to `tenant_id`
	azJWT, err := SignRS256TestJWT(azureKey, "az-kid-1", map[string]any{
		"iss":                "https://login.microsoftonline.com/tenant-azure-1/v2.0",
		"aud":                "api://cloudsql-edge",
		"sub":                "oid-alice",
		"preferred_username": "alice@contoso.com",
		"tid":                "contoso-tenant",
		"exp":                time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	req1, _ := http.NewRequest(http.MethodGet, "/v1/query", nil)
	req1.Header.Set("Authorization", "Bearer "+azJWT)
	p1, err := authenticator.AuthenticateRequest(context.Background(), req1)
	if err != nil {
		t.Fatalf("Azure Entra JWT auth failed: %v", err)
	}
	if p1.AuthMethod != "jwks:azure-entra" || p1.Attributes["tenant_id"] != "contoso-tenant" {
		t.Fatalf("unexpected Azure principal: %+v", p1)
	}

	// 2. AWS Cognito / ALB JWT via X-Amzn-Oidc-Data header with `custom:tenant_id`
	awsJWT, err := SignRS256TestJWT(awsKey, "aws-kid-1", map[string]any{
		"iss":              "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_ABC123",
		"aud":              "edge-client-id",
		"sub":              "cognito-bob",
		"email":            "bob@acme.io",
		"custom:tenant_id": "acme",
		"exp":              time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodGet, "/v1/query", nil)
	req2.Header.Set("X-Amzn-Oidc-Data", awsJWT)
	p2, err := authenticator.AuthenticateRequest(context.Background(), req2)
	if err != nil {
		t.Fatalf("AWS Cognito/ALB JWT auth failed: %v", err)
	}
	if p2.AuthMethod != "jwks:aws-cognito" || p2.Attributes["tenant_id"] != "acme" {
		t.Fatalf("unexpected AWS principal: %+v", p2)
	}
}
