package gcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// CloudEvent represents a CNCF CloudEvents v1.0 envelope used natively by Google Cloud Eventarc.
type CloudEvent struct {
	SpecVersion     string         `json:"specversion"`
	ID              string         `json:"id"`
	Source          string         `json:"source"`
	Type            string         `json:"type"`
	Subject         string         `json:"subject,omitempty"`
	Time            time.Time      `json:"time"`
	DataContentType string         `json:"datacontenttype,omitempty"`
	Tenant          string         `json:"tenant,omitempty"`
	Data            map[string]any `json:"data,omitempty"`
}

// NewCloudEvent builds a valid CloudEvents v1.0 payload.
func NewCloudEvent(source, eventType, subject, tenant string, data map[string]any) CloudEvent {
	var rb [6]byte
	_, _ = rand.Read(rb[:])
	if source == "" {
		source = "//cloudsql-edge"
	}
	return CloudEvent{
		SpecVersion:     "1.0",
		ID:              "ce_" + hex.EncodeToString(rb[:]),
		Source:          source,
		Type:            eventType,
		Subject:         subject,
		Time:            time.Now().UTC(),
		DataContentType: "application/json",
		Tenant:          tenant,
		Data:            data,
	}
}

// EmitCloudEvent posts a CloudEvent in binary-mode (ce-* headers + JSON data body) to an Eventarc HTTP endpoint.
func EmitCloudEvent(ctx context.Context, client *http.Client, endpoint string, ev CloudEvent) error {
	if strings.TrimSpace(endpoint) == "" {
		return nil
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	body, err := json.Marshal(ev.Data)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("ce-specversion", ev.SpecVersion)
	req.Header.Set("ce-id", ev.ID)
	req.Header.Set("ce-source", ev.Source)
	req.Header.Set("ce-type", ev.Type)
	req.Header.Set("ce-time", ev.Time.UTC().Format(time.RFC3339))
	if ev.Subject != "" {
		req.Header.Set("ce-subject", ev.Subject)
	}
	if ev.Tenant != "" {
		req.Header.Set("ce-tenant", ev.Tenant)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("eventarc endpoint returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// ParseCloudEvent decodes either Binary-Mode (ce-* headers) or Structured-Mode (application/cloudevents+json) HTTP requests.
func ParseCloudEvent(r *http.Request) (CloudEvent, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		return CloudEvent{}, err
	}
	if ceType := strings.TrimSpace(r.Header.Get("ce-type")); ceType != "" {
		ev := CloudEvent{
			SpecVersion: r.Header.Get("ce-specversion"),
			ID:          r.Header.Get("ce-id"),
			Source:      r.Header.Get("ce-source"),
			Type:        ceType,
			Subject:     r.Header.Get("ce-subject"),
			Tenant:      r.Header.Get("ce-tenant"),
			Time:        time.Now().UTC(),
		}
		if ev.SpecVersion == "" {
			ev.SpecVersion = "1.0"
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			var data map[string]any
			if err := json.Unmarshal(raw, &data); err != nil {
				return CloudEvent{}, fmt.Errorf("invalid binary CloudEvent JSON body: %w", err)
			}
			ev.Data = data
		}
		return ev, nil
	}

	var ev CloudEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		return CloudEvent{}, fmt.Errorf("invalid structured CloudEvent JSON: %w", err)
	}
	if ev.Type == "" || ev.Source == "" {
		return CloudEvent{}, errors.New("CloudEvent requires 'type' and 'source'")
	}
	if ev.SpecVersion == "" {
		ev.SpecVersion = "1.0"
	}
	return ev, nil
}
