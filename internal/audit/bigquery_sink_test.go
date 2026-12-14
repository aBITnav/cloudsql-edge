package audit

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestBatchedBigQuerySinkFlushesInsertAllRows(t *testing.T) {
	received := make(chan string, 2)
	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if !strings.Contains(r.URL.String(), "/projects/my-proj/datasets/audit_ds/tables/edge_events/insertAll") {
				t.Errorf("unexpected BigQuery endpoint: %s", r.URL.String())
			}
			b, _ := io.ReadAll(r.Body)
			received <- string(b)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"kind":"bigquery#tableDataInsertAllResponse"}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	sink := NewBatchedBigQuerySink("my-proj.audit_ds.edge_events", 2, time.Minute, "gcp-tok", client)
	l := NewLogger(50, "")
	l.SetBigQuerySink(sink)

	l.Record(Event{RequestID: "req-1", Principal: "a1", Tenant: "acme", Action: "query", Status: "ok"})
	l.Record(Event{RequestID: "req-2", Principal: "a2", Tenant: "acme", Action: "query", Status: "ok"})

	if err := l.Close(context.Background()); err != nil {
		t.Fatalf("close audit logger: %v", err)
	}

	select {
	case payload := <-received:
		if !strings.Contains(payload, `"bigquery#tableDataInsertAllRequest"`) || !strings.Contains(payload, `"req-1"`) || !strings.Contains(payload, `"req-2"`) {
			t.Fatalf("unexpected BigQuery insertAll payload: %s", payload)
		}
	default:
		t.Fatal("expected BigQuery batch flush after reaching batchSize=2")
	}
}
