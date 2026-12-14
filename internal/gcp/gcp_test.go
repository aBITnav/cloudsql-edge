package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

type gcpRTFunc func(*http.Request) (*http.Response, error)

func (f gcpRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGCPAdaptersSecretManagerCloudEventsTasksBigQueryAndDLP(t *testing.T) {
	ctx := context.Background()

	// 1. SecretManagerWatcher dual-key rotation
	a, _ := auth.NewAuthenticator(config.AuthConfig{
		Issuer:      "cloudsql-edge",
		SigningKeys: []config.SigningKey{{KeyID: "k1", Secret: "0123456789abcdef0123456789abcdef"}},
	}, nil)
	newSecretB64 := base64.StdEncoding.EncodeToString([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	smClient := &http.Client{
		Transport: gcpRTFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(strings.NewReader(`{"name":"projects/p/secrets/s/versions/7","payload":{"data":"` + newSecretB64 + `"}}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	watcher := NewSecretManagerWatcher(config.SecretRotationConfig{
		Enabled:          true,
		EndpointOverride: "https://sm.example.invalid/latest",
	}, a, "gcp-tok", smClient)
	rotated, kid, err := watcher.PollOnce(ctx)
	if err != nil || !rotated || kid != "sm-v7" {
		t.Fatalf("secret rotation failed: rotated=%v kid=%q err=%v", rotated, kid, err)
	}
	if _, err := a.MintToken("sm-v7", auth.Claims{Subject: "rot-test"}); err != nil {
		t.Fatalf("expected new rotated key sm-v7 active: %v", err)
	}

	// 2. CloudEvents v1.0 Emit + Parse (binary mode)
	var capturedCE *http.Request
	ceClient := &http.Client{
		Transport: gcpRTFunc(func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(b))
			capturedCE = r
			return &http.Response{StatusCode: 202, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		}),
	}
	ev := NewCloudEvent("//cloudsql-edge", "com.cloudsql.edge.cdc.row_changed", "orders", "acme", map[string]any{"id": 99})
	if err := EmitCloudEvent(ctx, ceClient, "https://eventarc.example.invalid", ev); err != nil {
		t.Fatal(err)
	}
	parsedCE, err := ParseCloudEvent(capturedCE)
	if err != nil || parsedCE.Type != "com.cloudsql.edge.cdc.row_changed" || parsedCE.Tenant != "acme" {
		t.Fatalf("unexpected parsed CloudEvent: %+v err=%v", parsedCE, err)
	}

	// 3. Cloud Tasks REST v2 Dispatch
	var capturedTask string
	ctClient := &http.Client{
		Transport: gcpRTFunc(func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			capturedTask = string(b)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"name":"projects/p/locations/us-central1/queues/q/tasks/t1"}`)), Header: make(http.Header)}, nil
		}),
	}
	disp := NewCloudTasksDispatcher(config.CloudTasksConfig{
		Enabled:          true,
		Project:          "p",
		Location:         "us-central1",
		Queue:            "q",
		TargetBaseURL:    "https://edge.example.com",
		ServiceAccount:   "sa@p.iam.gserviceaccount.com",
		EndpointOverride: "https://tasks.example.invalid",
	}, "gcp-tok", ctClient)
	job, err := disp.Dispatch(ctx, "acme", "agent-1", DispatchJobRequest{Path: "/v1/query", Payload: map[string]any{"sql": "SELECT 1"}})
	if err != nil || job.TaskName == "" || !strings.Contains(capturedTask, "oidcToken") {
		t.Fatalf("cloud tasks dispatch failed: job=%+v err=%v body=%s", job, err, capturedTask)
	}

	// 4. BigQuery Federated Bridge (blocks DELETE, enforces verified @tenant_id)
	var capturedBQ string
	bqClient := &http.Client{
		Transport: gcpRTFunc(func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			capturedBQ = string(b)
			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(strings.NewReader(`{"schema":{"fields":[{"name":"total","type":"INT64"}]},"rows":[{"f":[{"v":"42"}]}]}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	bq := NewBigQueryFederatedClient(config.BigQueryFederatedConfig{
		Enabled:          true,
		Project:          "p",
		MaxBytesBilled:   1000000,
		EndpointOverride: "https://bq.example.invalid/queries",
	}, "gcp-tok", bqClient)
	if _, err := bq.Query(ctx, "acme", FederatedQueryRequest{SQL: "DELETE FROM analytics.orders WHERE 1=1"}); err == nil {
		t.Fatal("expected federated BigQuery bridge to block write SQL")
	}
	bqRes, err := bq.Query(ctx, "acme", FederatedQueryRequest{
		SQL:    "SELECT COUNT(*) AS total FROM analytics.orders WHERE tenant_id = @tenant_id",
		Params: map[string]any{"tenant_id": "SPOOFED_GLOBEX"},
	})
	if err != nil || bqRes.RowCount != 1 || strings.Contains(capturedBQ, "SPOOFED_GLOBEX") || !strings.Contains(capturedBQ, `"acme"`) {
		t.Fatalf("unexpected BigQuery federated result or tenant spoof: res=%+v err=%v req=%s", bqRes, err, capturedBQ)
	}

	// 5. Cloud DLP Adapter plugged into guardrails.Redactor
	dlpClient := &http.Client{
		Transport: gcpRTFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(strings.NewReader(`{"item":{"value":"Patient [PERSON_NAME] admitted"}}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	dlp := NewCloudDLPDeidentifier(config.DLPConfig{Enabled: true, EndpointOverride: "https://dlp.example.invalid"}, dlpClient)
	redactor := guardrails.NewRedactor(config.PIIConfig{Enabled: true, ApplyToHTTP: true, ScrubPatterns: true})
	redactor.SetDeidentifier(dlp)
	qr := &db.QueryResult{
		Columns: []db.Column{{Name: "note"}},
		Rows:    []map[string]any{{"note": "Patient John Doe admitted"}},
	}
	if n := redactor.RedactResult(qr, false); n != 1 || qr.Rows[0]["note"] != "Patient [PERSON_NAME] admitted" {
		t.Fatalf("expected Cloud DLP redaction, got n=%d row=%+v", n, qr.Rows[0])
	}
	_ = httptest.NewRecorder()
}
