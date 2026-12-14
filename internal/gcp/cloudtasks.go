package gcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// DispatchJobRequest describes an asynchronous durable job to enqueue via Google Cloud Tasks REST v2.
type DispatchJobRequest struct {
	Path            string         `json:"path"`                       // e.g. "/v1/query" or "/a2a"
	Payload         map[string]any `json:"payload"`                    // JSON body delivered to target
	ScheduleDelayMS int            `json:"schedule_delay_ms,omitempty"`
	WorkflowID      string         `json:"workflow_id,omitempty"`
}

// DispatchedJob is the receipt returned after creating a Cloud Task.
type DispatchedJob struct {
	TaskName     string    `json:"task_name"`
	Queue        string    `json:"queue"`
	TargetURL    string    `json:"target_url"`
	ScheduleTime time.Time `json:"schedule_time"`
	Mocked       bool      `json:"mocked,omitempty"`
}

// CloudTasksDispatcher creates durable, retryable HTTP tasks via Google Cloud Tasks REST API v2.
type CloudTasksDispatcher struct {
	cfg         config.CloudTasksConfig
	bearerToken string
	client      *http.Client
}

// NewCloudTasksDispatcher creates a CloudTasksDispatcher.
func NewCloudTasksDispatcher(cfg config.CloudTasksConfig, bearerToken string, client *http.Client) *CloudTasksDispatcher {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &CloudTasksDispatcher{
		cfg:         cfg,
		bearerToken: bearerToken,
		client:      client,
	}
}

// Dispatch creates a durable Cloud Task targeting TargetBaseURL + req.Path.
func (d *CloudTasksDispatcher) Dispatch(ctx context.Context, tenant, subject string, req DispatchJobRequest) (*DispatchedJob, error) {
	if !d.cfg.Enabled {
		return nil, errors.New("cloud_tasks dispatcher is disabled")
	}
	if !strings.HasPrefix(req.Path, "/") {
		return nil, errors.New("job path must start with '/' (e.g. '/v1/query')")
	}
	targetURL := strings.TrimRight(d.cfg.TargetBaseURL, "/") + req.Path
	sched := time.Now().UTC().Add(time.Duration(req.ScheduleDelayMS) * time.Millisecond)

	if d.cfg.MockMode {
		var rb [5]byte
		_, _ = rand.Read(rb[:])
		return &DispatchedJob{
			TaskName:     fmt.Sprintf("projects/%s/locations/%s/queues/%s/tasks/mock_%s", d.cfg.Project, d.cfg.Location, d.cfg.Queue, hex.EncodeToString(rb[:])),
			Queue:        d.cfg.Queue,
			TargetURL:    targetURL,
			ScheduleTime: sched,
			Mocked:       true,
		}, nil
	}

	ep := strings.TrimSpace(d.cfg.EndpointOverride)
	if ep == "" {
		ep = fmt.Sprintf("https://cloudtasks.googleapis.com/v2/projects/%s/locations/%s/queues/%s/tasks",
			d.cfg.Project, d.cfg.Location, d.cfg.Queue)
	}
	bodyBytes, err := json.Marshal(req.Payload)
	if err != nil {
		return nil, err
	}
	hdrs := map[string]string{
		"Content-Type":       "application/json",
		"X-CloudSQL-Tenant":  tenant,
		"X-CloudSQL-Subject": subject,
	}
	if req.WorkflowID != "" {
		hdrs["X-CloudSQL-Workflow-Id"] = req.WorkflowID
	}
	httpReqSpec := map[string]any{
		"httpMethod": "POST",
		"url":        targetURL,
		"headers":    hdrs,
		"body":       base64.StdEncoding.EncodeToString(bodyBytes),
	}
	if d.cfg.ServiceAccount != "" {
		httpReqSpec["oidcToken"] = map[string]any{
			"serviceAccountEmail": d.cfg.ServiceAccount,
			"audience":            d.cfg.TargetBaseURL,
		}
	}
	taskBody := map[string]any{
		"task": map[string]any{
			"scheduleTime": sched.Format(time.RFC3339),
			"httpRequest":  httpReqSpec,
		},
	}
	raw, _ := json.Marshal(taskBody)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if d.bearerToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+d.bearerToken)
	}
	resp, err := d.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("cloud tasks API returned HTTP %d", resp.StatusCode)
	}
	var created struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&created)
	return &DispatchedJob{
		TaskName:     created.Name,
		Queue:        d.cfg.Queue,
		TargetURL:    targetURL,
		ScheduleTime: sched,
	}, nil
}
