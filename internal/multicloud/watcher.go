package multicloud

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// KeyRotator is implemented by *auth.Authenticator to accept zero-downtime rotated signing keys.
type KeyRotator interface {
	RotateSigningKey(newKey config.SigningKey, maxRetained int) error
}

// CloudSecretWatcher polls AWS Secrets Manager or Azure Key Vault on a background ticker
// and rotates signing keys into the Authenticator with dual-key grace overlap.
type CloudSecretWatcher struct {
	cfg           config.SecretRotationConfig
	rotator       KeyRotator
	awsCreds      AWSCredentials
	azureProvider *AzureEntraTokenProvider
	client        *http.Client

	mu      sync.Mutex
	lastKID string
	stopCh  chan struct{}
	stopped bool
}

// NewCloudSecretWatcher constructs a background secret-rotation watcher for AWS Secrets Manager or Azure Key Vault.
func NewCloudSecretWatcher(cfg config.SecretRotationConfig, rotator KeyRotator, client *http.Client) *CloudSecretWatcher {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Minute
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	var azProv *AzureEntraTokenProvider
	if cfg.Provider == config.ProviderAzure {
		azProv = NewAzureEntraTokenProvider(AzureEntraConfig{Resource: AzureKeyVaultResource}, client)
	}
	return &CloudSecretWatcher{
		cfg:           cfg,
		rotator:       rotator,
		azureProvider: azProv,
		client:        client,
		stopCh:        make(chan struct{}),
	}
}

// PollOnce fetches the latest secret from AWS Secrets Manager or Azure Key Vault and rotates it if changed.
func (w *CloudSecretWatcher) PollOnce(ctx context.Context) (bool, error) {
	var (
		key config.SigningKey
		err error
	)
	switch w.cfg.Provider {
	case config.ProviderAWS:
		creds, cErr := ResolveAWSCredentials(ctx, w.awsCreds, w.client)
		if cErr != nil {
			return false, cErr
		}
		key, err = FetchAWSSecretSigningKey(ctx, w.cfg, creds, w.client)
	case config.ProviderAzure:
		tok := ""
		if w.azureProvider != nil {
			tok, err = w.azureProvider.Token(ctx)
			if err != nil {
				return false, err
			}
		}
		key, err = FetchAzureKeyVaultSigningKey(ctx, w.cfg, tok, w.client)
	default:
		return false, nil
	}
	if err != nil {
		return false, err
	}
	w.mu.Lock()
	unchanged := key.KeyID == w.lastKID
	w.mu.Unlock()
	if unchanged {
		return false, nil
	}
	if w.rotator != nil {
		if err := w.rotator.RotateSigningKey(key, 2); err != nil {
			return false, err
		}
	}
	w.mu.Lock()
	w.lastKID = key.KeyID
	w.mu.Unlock()
	return true, nil
}

// Start begins periodic background polling.
func (w *CloudSecretWatcher) Start() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = w.PollOnce(ctx)
		cancel()

		t := time.NewTicker(w.cfg.PollInterval)
		defer t.Stop()
		for {
			select {
			case <-w.stopCh:
				return
			case <-t.C:
				pctx, pcancel := context.WithTimeout(context.Background(), 10*time.Second)
				_, _ = w.PollOnce(pctx)
				pcancel()
			}
		}
	}()
}

// Stop terminates background polling cleanly.
func (w *CloudSecretWatcher) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.stopped {
		w.stopped = true
		close(w.stopCh)
	}
}
