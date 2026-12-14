package multicloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// AzureOSSRDBMSResource is the Entra ID OAuth2 resource scope for Azure Database for PostgreSQL & MySQL.
	AzureOSSRDBMSResource = "https://ossrdbms-aad.database.windows.net"
	// AzureSQLResource is the Entra ID OAuth2 resource scope for Azure SQL Database.
	AzureSQLResource = "https://database.windows.net"
	// AzureKeyVaultResource is the Entra ID OAuth2 resource scope for Azure Key Vault.
	AzureKeyVaultResource = "https://vault.azure.net"
	// AzureARMResource is the Entra ID OAuth2 resource scope for Azure Resource Manager (backups/management).
	AzureARMResource = "https://management.azure.com"
)

// AzureEntraConfig configures Azure Managed Identity or Service Principal token acquisition.
type AzureEntraConfig struct {
	TenantID         string
	ClientID         string
	ClientSecret     string
	Resource         string
	EndpointOverride string // Optional test/mock token endpoint override
}

// AzureEntraTokenProvider acquires and caches Entra ID access tokens with zero external SDK dependencies.
type AzureEntraTokenProvider struct {
	cfg    AzureEntraConfig
	client *http.Client

	mu      sync.Mutex
	cached  string
	expires time.Time
}

// NewAzureEntraTokenProvider creates a caching Azure Entra ID token provider.
func NewAzureEntraTokenProvider(cfg AzureEntraConfig, client *http.Client) *AzureEntraTokenProvider {
	if cfg.TenantID == "" {
		cfg.TenantID = os.Getenv("AZURE_TENANT_ID")
	}
	if cfg.ClientID == "" {
		cfg.ClientID = os.Getenv("AZURE_CLIENT_ID")
	}
	if cfg.ClientSecret == "" {
		cfg.ClientSecret = os.Getenv("AZURE_CLIENT_SECRET")
	}
	if cfg.Resource == "" {
		cfg.Resource = AzureOSSRDBMSResource
	}
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &AzureEntraTokenProvider{cfg: cfg, client: client}
}

// Token returns a valid Azure Entra ID Bearer/DB access token, refreshing automatically before expiry.
func (p *AzureEntraTokenProvider) Token(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.cached != "" && time.Now().Add(2*time.Minute).Before(p.expires) {
		return p.cached, nil
	}

	var (
		tok string
		exp time.Time
		err error
	)

	// 1. Service Principal Client Credentials flow (works everywhere: GCP, AWS, CI, laptops)
	if p.cfg.TenantID != "" && p.cfg.ClientID != "" && p.cfg.ClientSecret != "" {
		tok, exp, err = p.fetchClientCredentials(ctx)
	} else {
		// 2. Azure Managed Identity (App Service / Container Apps IDENTITY_ENDPOINT or Azure VM IMDS)
		tok, exp, err = p.fetchManagedIdentity(ctx)
	}
	if err != nil {
		return "", err
	}
	p.cached = tok
	p.expires = exp
	return tok, nil
}

func (p *AzureEntraTokenProvider) fetchClientCredentials(ctx context.Context) (string, time.Time, error) {
	tokenURL := p.cfg.EndpointOverride
	if tokenURL == "" {
		tokenURL = fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", url.PathEscape(p.cfg.TenantID))
	}
	scope := strings.TrimRight(p.cfg.Resource, "/") + "/.default"
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", p.cfg.ClientID)
	form.Set("client_secret", p.cfg.ClientSecret)
	form.Set("scope", scope)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("azure entra client_credentials request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", time.Time{}, fmt.Errorf("azure entra HTTP %d: %s", resp.StatusCode, string(readLimitedBody(resp.Body)))
	}
	return parseAzureTokenResponse(resp)
}

func (p *AzureEntraTokenProvider) fetchManagedIdentity(ctx context.Context) (string, time.Time, error) {
	endpoint := p.cfg.EndpointOverride
	headerKey := "Metadata"
	headerVal := "true"
	apiVersion := "2018-02-01"

	if endpoint == "" {
		if idEP := os.Getenv("IDENTITY_ENDPOINT"); idEP != "" {
			endpoint = idEP
			headerKey = "X-IDENTITY-HEADER"
			headerVal = os.Getenv("IDENTITY_HEADER")
			apiVersion = "2019-08-01"
		} else {
			endpoint = "http://169.254.169.254/metadata/identity/oauth2/token"
		}
	}

	u, err := url.Parse(endpoint)
	if err != nil {
		return "", time.Time{}, err
	}
	q := u.Query()
	q.Set("api-version", apiVersion)
	q.Set("resource", p.cfg.Resource)
	if p.cfg.ClientID != "" {
		q.Set("client_id", p.cfg.ClientID)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", time.Time{}, err
	}
	if headerVal != "" {
		req.Header.Set(headerKey, headerVal)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("azure managed identity request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", time.Time{}, fmt.Errorf("azure managed identity HTTP %d: %s", resp.StatusCode, string(readLimitedBody(resp.Body)))
	}
	return parseAzureTokenResponse(resp)
}

func parseAzureTokenResponse(resp *http.Response) (string, time.Time, error) {
	var body struct {
		AccessToken string      `json:"access_token"`
		ExpiresIn   json.Number `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", time.Time{}, err
	}
	if body.AccessToken == "" {
		return "", time.Time{}, errors.New("azure entra returned empty access_token")
	}
	secs, _ := body.ExpiresIn.Int64()
	if secs <= 0 {
		secs = 3600
	}
	return body.AccessToken, time.Now().Add(time.Duration(secs) * time.Second), nil
}
