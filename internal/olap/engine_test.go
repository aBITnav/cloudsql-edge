package olap

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOLAPClickHouseGuardrailsAndTenantParam(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		if req.URL.Query().Get("readonly") != "1" {
			t.Errorf("expected readonly=1")
		}
		if req.URL.Query().Get("param_tenant_id") != "acme" {
			t.Errorf("expected verified param_tenant_id=acme, got %q", req.URL.Query().Get("param_tenant_id"))
		}
		_ = json.NewEncoder(rec).Encode(map[string]any{
			"meta": []map[string]string{{"name": "events", "type": "UInt64"}},
			"data": []map[string]any{{"events": 999}},
		})
		return rec.Result(), nil
	})}

	eng := NewEngine(config.OLAPConfig{
		Enabled:  true,
		Backend:  "clickhouse",
		Endpoint: "https://clickhouse.mock.local",
		Database: "analytics",
	}, client)

	// Spoofed param tenant_id must be overwritten by verified "acme"
	res, err := eng.Query(context.Background(), "acme", QueryRequest{
		SQL:    "SELECT count() AS events FROM clicks WHERE tenant_id = {tenant_id:String}",
		Params: map[string]string{"tenant_id": "globex"},
	})
	if err != nil || res.RowCount != 1 {
		t.Fatalf("ClickHouse query failed: %+v err=%v", res, err)
	}

	// Mutations MUST be blocked
	if _, err := eng.Query(context.Background(), "acme", QueryRequest{SQL: "DROP TABLE clicks"}); err == nil {
		t.Fatal("expected DROP TABLE to be blocked on OLAP engine")
	}
}
