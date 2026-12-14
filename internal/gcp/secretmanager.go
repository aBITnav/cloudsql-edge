package gcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// SecretManagerWatcher polls the public Google Cloud Secret Manager REST v1 API
// and performs zero-downtime dual-key HMAC rotation on the active Authenticator.
type SecretManagerWatcher struct {
	cfg         config.SecretRotationConfig
	auth        *auth.Authenticator
	bearerToken string
	client      *http.Client

	mu          sync.Mutex
	lastVersion string
	cancel      context.CancelFunc
	wg          sync.WaitGroup
}

// NewSecretManagerWatcher creates a SecretManagerWatcher.
func NewSecretManagerWatcher(cfg config.SecretRotationConfig, a *auth.Authenticator, bearerToken string, client *http.Client) *SecretManagerWatcher {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Minute
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &SecretManagerWatcher{
		cfg:         cfg,
		auth:        a,
		bearerToken: bearerToken,
		client:      client,
	}
}

// PollOnce fetches the latest secret version from Secret Manager REST v1 and rotates keys if changed.
func (w *SecretManagerWatcher) PollOnce(ctx context.Context) (bool, string, error) {
	if !w.cfg.Enabled {
		return false, "", nil
	}
	ep := strings.TrimSpace(w.cfg.EndpointOverride)
	if ep == "" {
		ep = fmt.Sprintf("https://secretmanager.googleapis.com/v1/projects/%s/secrets/%s/versions/latest:access",
			w.cfg.Project, w.cfg.SecretName)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
	if err != nil {
		return false, "", err
	}
	if w.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+w.bearerToken)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return false, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return false, "", fmt.Errorf("secret manager returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Name    string `json:"name"`
		Payload struct {
			Data string `json:"data"`
		} `json:"payload"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return false, "", err
	}
	rawBytes, err := base64.StdEncoding.DecodeString(parsed.Payload.Data)
	if err != nil {
		return false, "", fmt.Errorf("decode secret payload: %w", err)
	}
	secretVal := strings.TrimSpace(string(rawBytes))
	versionTag := parsed.Name
	if idx := strings.LastIndex(versionTag, "/versions/"); idx >= 0 {
		versionTag = "sm-v" + versionTag[idx+len("/versions/"):]
	}
	if versionTag == "" {
		versionTag = fmt.Sprintf("sm-%d", time.Now().UTC().Unix())
	}

	w.mu.Lock()
	unchanged := versionTag == w.lastVersion && w.lastVersion != ""
	w.mu.Unlock()
	if unchanged {
		return false, versionTag, nil
	}

	// Keep both the new secret and previous active key valid (dual-key grace overlap, zero dropped requests).
	if err := w.auth.RotateSigningKey(config.SigningKey{KeyID: versionTag, Secret: secretVal}, 2); err != nil {
		return false, "", err
	}
	w.mu.Lock()
	w.lastVersion = versionTag
	w.mu.Unlock()
	return true, versionTag, nil
}

// Start launches background polling until Stop is called.
func (w *SecretManagerWatcher) Start() {
	if !w.cfg.Enabled {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	w.mu.Lock()
	w.cancel = cancel
	w.mu.Unlock()

	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		ticker := time.NewTicker(w.cfg.PollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				pCtx, pCancel := context.WithTimeout(ctx, 10*time.Second)
				_, _, _ = w.PollOnce(pCtx)
				pCancel()
			}
		}
	}()
}

// Stop halts background polling cleanly.
func (w *SecretManagerWatcher) Stop() {
	w.mu.Lock()
	cancel := w.cancel
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	w.wg.Wait()
}
