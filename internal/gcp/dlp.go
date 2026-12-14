package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// CloudDLPDeidentifier integrates Google Cloud Sensitive Data Protection (Cloud DLP REST v2)
// `content:deidentify` into cloudsql-edge's PII redaction middleware for regulated HIPAA/PCI infoTypes.
type CloudDLPDeidentifier struct {
	cfg    config.DLPConfig
	client *http.Client
}

// NewCloudDLPDeidentifier creates a Cloud DLP de-identifier adapter (returns nil when disabled).
func NewCloudDLPDeidentifier(cfg config.DLPConfig, client *http.Client) *CloudDLPDeidentifier {
	if !cfg.Enabled {
		return nil
	}
	if len(cfg.InfoTypes) == 0 {
		cfg.InfoTypes = []string{"PERSON_NAME", "US_SOCIAL_SECURITY_NUMBER", "CREDIT_CARD_NUMBER", "MEDICAL_RECORD_NUMBER"}
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &CloudDLPDeidentifier{cfg: cfg, client: client}
}

// DeidentifyText sends text to Cloud DLP `content:deidentify` and returns the redacted output.
func (d *CloudDLPDeidentifier) DeidentifyText(ctx context.Context, text string) (string, error) {
	if d == nil || !d.cfg.Enabled || strings.TrimSpace(text) == "" {
		return text, nil
	}
	ep := strings.TrimSpace(d.cfg.EndpointOverride)
	if ep == "" {
		ep = fmt.Sprintf("https://dlp.googleapis.com/v2/projects/%s/content:deidentify", d.cfg.Project)
	}
	infoTypes := make([]map[string]string, len(d.cfg.InfoTypes))
	for i, it := range d.cfg.InfoTypes {
		infoTypes[i] = map[string]string{"name": it}
	}
	payload := map[string]any{
		"inspectConfig": map[string]any{
			"infoTypes": infoTypes,
		},
		"deidentifyConfig": map[string]any{
			"infoTypeTransformations": map[string]any{
				"transformations": []map[string]any{
					{
						"primitiveTransformation": map[string]any{
							"replaceWithInfoTypeConfig": map[string]any{},
						},
					},
				},
			},
		},
		"item": map[string]any{"value": text},
	}
	raw, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(raw))
	if err != nil {
		return text, err
	}
	req.Header.Set("Content-Type", "application/json")
	if d.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+d.cfg.BearerToken)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return text, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return text, fmt.Errorf("cloud DLP returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Item struct {
			Value string `json:"value"`
		} `json:"item"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return text, err
	}
	if out.Item.Value == "" {
		return text, nil
	}
	return out.Item.Value, nil
}
