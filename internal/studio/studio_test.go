package studio

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStudioServeHTTP(t *testing.T) {
	rec := httptest.NewRecorder()
	ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/studio", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	body := rec.Body.String()
	for _, want := range []string{"/v1/query", "/v1/metrics-catalog", "/v1/sandboxes", "/v1/rest/", "/v1/events/publish", "/mcp"} {
		if !strings.Contains(body, want) {
			t.Fatalf("studio HTML missing expected endpoint %q", want)
		}
	}
}
