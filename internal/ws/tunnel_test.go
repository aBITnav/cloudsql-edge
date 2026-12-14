package ws

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestTunnelDisabledAndCapacityChecks(t *testing.T) {
	eng := db.NewMockEngine()

	disabled := NewTunnel(config.WSConfig{Enabled: false}, eng, slog.Default())
	rec := httptest.NewRecorder()
	disabled.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/ws", nil))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "WS_DISABLED") {
		t.Fatalf("expected 404 WS_DISABLED, got %d %s", rec.Code, rec.Body.String())
	}

	capped := NewTunnel(config.WSConfig{Enabled: true, MaxActive: 1}, eng, slog.Default())
	capped.active.Store(1)
	if capped.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount=1, got %d", capped.ActiveCount())
	}
	rec2 := httptest.NewRecorder()
	capped.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/v1/ws", nil))
	if rec2.Code != http.StatusServiceUnavailable || !strings.Contains(rec2.Body.String(), "WS_CAPACITY") {
		t.Fatalf("expected 503 WS_CAPACITY, got %d %s", rec2.Code, rec2.Body.String())
	}
}
