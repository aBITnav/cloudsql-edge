package multicloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// FetchAWSSecretSigningKey fetches a signing key from AWS Secrets Manager using SigV4 REST (zero external SDK deps).
// Supports either JSON {"key_id":"k2","secret":"..."} or a raw secret string (>= 32 chars).
func FetchAWSSecretSigningKey(ctx context.Context, cfg config.SecretRotationConfig, creds AWSCredentials, client *http.Client) (config.SigningKey, error) {
	if cfg.SecretName == "" {
		return config.SigningKey{}, errors.New("secret_rotation.secret_name is required for AWS Secrets Manager")
	}
	region := cfg.AWSRegion
	if region == "" {
		region = "us-east-1"
	}
	endpoint := cfg.EndpointOverride
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://secretsmanager.%s.amazonaws.com/", region)
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	payload, _ := json.Marshal(map[string]string{"SecretId": cfg.SecretName})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return config.SigningKey{}, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "secretsmanager.GetSecretValue")
	SignAWSRequest(req, payload, "secretsmanager", region, creds, time.Now().UTC())

	resp, err := client.Do(req)
	if err != nil {
		return config.SigningKey{}, fmt.Errorf("aws secretsmanager request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return config.SigningKey{}, fmt.Errorf("aws secretsmanager HTTP %d: %s", resp.StatusCode, string(readLimitedBody(resp.Body)))
	}
	var res struct {
		VersionID    string `json:"VersionId"`
		SecretString string `json:"SecretString"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return config.SigningKey{}, err
	}
	return parseSigningKeyPayload(res.SecretString, "aws-"+shortVersion(res.VersionID))
}

// FetchAzureKeyVaultSigningKey fetches a signing key from Azure Key Vault REST API v7.4 using an Entra ID Bearer token.
func FetchAzureKeyVaultSigningKey(ctx context.Context, cfg config.SecretRotationConfig, bearerToken string, client *http.Client) (config.SigningKey, error) {
	if cfg.SecretName == "" {
		return config.SigningKey{}, errors.New("secret_rotation.secret_name is required for Azure Key Vault")
	}
	base := strings.TrimRight(cfg.EndpointOverride, "/")
	if base == "" {
		base = strings.TrimRight(cfg.AzureVaultURL, "/")
	}
	if base == "" {
		return config.SigningKey{}, errors.New("secret_rotation.azure_vault_url is required for Azure Key Vault")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	u := fmt.Sprintf("%s/secrets/%s?api-version=7.4", base, url.PathEscape(cfg.SecretName))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return config.SigningKey{}, err
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	resp, err := client.Do(req)
	if err != nil {
		return config.SigningKey{}, fmt.Errorf("azure key vault request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return config.SigningKey{}, fmt.Errorf("azure key vault HTTP %d: %s", resp.StatusCode, string(readLimitedBody(resp.Body)))
	}
	var res struct {
		ID    string `json:"id"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return config.SigningKey{}, err
	}
	ver := "latest"
	if parts := strings.Split(strings.TrimRight(res.ID, "/"), "/"); len(parts) > 0 {
		ver = parts[len(parts)-1]
	}
	return parseSigningKeyPayload(res.Value, "az-"+shortVersion(ver))
}

func parseSigningKeyPayload(raw, defaultKID string) (config.SigningKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return config.SigningKey{}, errors.New("empty secret payload")
	}
	var parsed config.SigningKey
	if strings.HasPrefix(raw, "{") {
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil && parsed.Secret != "" {
			if parsed.KeyID == "" {
				parsed.KeyID = defaultKID
			}
			return parsed, nil
		}
	}
	return config.SigningKey{KeyID: defaultKID, Secret: raw}, nil
}

func shortVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "v1"
	}
	if len(v) > 8 {
		return v[:8]
	}
	return v
}
