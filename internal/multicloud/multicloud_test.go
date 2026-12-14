package multicloud

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newMockHTTPClient(h http.HandlerFunc) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec.Result(), nil
	})}
}

func TestAWSRDSIAMTokenGeneration(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	creds := AWSCredentials{
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		SessionToken:    "AQoDYXdzEJr",
	}
	tok, err := BuildAWSRDSIAMToken("prod-pg.abc123.us-east-1.rds.amazonaws.com", 5432, "us-east-1", "iam_reader", creds, now)
	if err != nil {
		t.Fatalf("BuildAWSRDSIAMToken failed: %v", err)
	}
	if !strings.HasPrefix(tok, "prod-pg.abc123.us-east-1.rds.amazonaws.com:5432/?") {
		t.Fatalf("unexpected RDS token prefix: %s", tok)
	}
	for _, want := range []string{
		"Action=connect",
		"DBUser=iam_reader",
		"X-Amz-Algorithm=AWS4-HMAC-SHA256",
		"X-Amz-Date=20260615T120000Z",
		"X-Amz-Expires=900",
		"X-Amz-Security-Token=AQoDYXdzEJr",
		"X-Amz-SignedHeaders=host",
		"X-Amz-Signature=",
	} {
		if !strings.Contains(tok, want) {
			t.Fatalf("RDS token missing %q: %s", want, tok)
		}
	}
	tok2, _ := BuildAWSRDSIAMToken("prod-pg.abc123.us-east-1.rds.amazonaws.com", 5432, "us-east-1", "iam_reader", creds, now)
	if tok != tok2 {
		t.Fatal("expected deterministic AWS SigV4 RDS token")
	}
}

func TestAzureEntraTokenProviderCaching(t *testing.T) {
	calls := 0
	client := newMockHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "entra-db-token-xyz",
			"expires_in":   3600,
		})
	})

	p := NewAzureEntraTokenProvider(AzureEntraConfig{
		TenantID:         "tenant-1",
		ClientID:         "client-1",
		ClientSecret:     "secret-1",
		Resource:         AzureOSSRDBMSResource,
		EndpointOverride: "https://login.microsoftonline.mock/token",
	}, client)

	t1, err := p.Token(context.Background())
	if err != nil || t1 != "entra-db-token-xyz" {
		t.Fatalf("unexpected token: %q err=%v", t1, err)
	}
	t2, err := p.Token(context.Background())
	if err != nil || t2 != t1 || calls != 1 {
		t.Fatalf("expected cached token on 2nd call (calls=%d)", calls)
	}
}

func TestAWSSecretsManagerAndAzureKeyVaultFetch(t *testing.T) {
	awsClient := newMockHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Errorf("missing SigV4 Authorization header")
		}
		if r.Header.Get("X-Amz-Target") != "secretsmanager.GetSecretValue" {
			t.Errorf("unexpected X-Amz-Target: %s", r.Header.Get("X-Amz-Target"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"VersionId":    "ver-12345678",
			"SecretString": `{"key_id":"aws-k2","secret":"0123456789abcdef0123456789abcdef"}`,
		})
	})

	key, err := FetchAWSSecretSigningKey(context.Background(), config.SecretRotationConfig{
		Provider:         config.ProviderAWS,
		AWSRegion:        "us-west-2",
		SecretName:       "edge-signing-key",
		EndpointOverride: "https://secretsmanager.mock.local/",
	}, AWSCredentials{AccessKeyID: "AKIA", SecretAccessKey: "SECRET"}, awsClient)
	if err != nil || key.KeyID != "aws-k2" {
		t.Fatalf("FetchAWSSecretSigningKey failed: %+v err=%v", key, err)
	}

	azClient := newMockHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer az-tok" {
			t.Errorf("missing Bearer header")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "https://myvault.vault.azure.net/secrets/edge-key/99887766",
			"value": "abcdef0123456789abcdef0123456789",
		})
	})

	azKey, err := FetchAzureKeyVaultSigningKey(context.Background(), config.SecretRotationConfig{
		Provider:         config.ProviderAzure,
		AzureVaultURL:    "https://myvault.vault.azure.net",
		SecretName:       "edge-key",
		EndpointOverride: "https://myvault.mock.local",
	}, "az-tok", azClient)
	if err != nil || azKey.KeyID != "az-99887766" || len(azKey.Secret) < 32 {
		t.Fatalf("FetchAzureKeyVaultSigningKey failed: %+v err=%v", azKey, err)
	}
}
