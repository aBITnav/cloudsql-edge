package audit

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLoggerRingBufferTelemetryAndSIEMWebhook(t *testing.T) {
	received := make(chan string, 1)
	l := NewLogger(50, "")
	l.httpClient = &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			received <- string(b)
			return &http.Response{
				StatusCode: http.StatusAccepted,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		}),
	}
	l.SetWebhookURL("https://siem.example.invalid/ingest")

	fp := FingerprintSQL("SELECT * FROM orders WHERE email = 'secret@acme.com' AND total > 99.5")
	if strings.Contains(fp, "secret@acme.com") || strings.Contains(fp, "99.5") {
		t.Fatalf("fingerprint leaked literal values: %q", fp)
	}

	l.Record(Event{
		Principal:      "agent-1",
		Tenant:         "acme",
		Channel:        "http",
		Action:         "query",
		SQLFingerprint: fp,
		Status:         "ok",
		DurationMS:     12.5,
		RowCount:       3,
	})

	events := l.Query(Filter{Tenant: "acme", Limit: 10})
	if len(events) != 1 || events[0].Principal != "agent-1" {
		t.Fatalf("unexpected audit events: %+v", events)
	}
	fps := l.TopFingerprints(5)
	if len(fps) != 1 || fps[0].Calls != 1 {
		t.Fatalf("unexpected fingerprint stats: %+v", fps)
	}
	tenants := l.TenantBreakdown()
	if len(tenants) != 1 || tenants[0].Tenant != "acme" {
		t.Fatalf("unexpected tenant stats: %+v", tenants)
	}

	select {
	case payload := <-received:
		if !strings.Contains(payload, `"tenant":"acme"`) || strings.Contains(payload, "secret@acme.com") {
			t.Fatalf("unexpected SIEM webhook payload: %s", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async SIEM webhook delivery")
	}
}
