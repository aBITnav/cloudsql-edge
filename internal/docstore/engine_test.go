package docstore

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newInMemoryClient(h http.HandlerFunc) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec.Result(), nil
	})}
}

func TestDocStoreTenantOverwriteNoSQLBlockerAndPII(t *testing.T) {
	redactor := guardrails.NewRedactor(config.PIIConfig{Enabled: true, ScrubPatterns: true})
	eng := NewEngine(config.DocStoreConfig{
		Enabled:             true,
		Backend:             "mock",
		TenantField:         "tenant_id",
		EnforceTenantFilter: true,
		AllowedCollections:  []string{"customers", "tickets"},
	}, redactor, nil)

	// 1. Attempt tenant spoofing {"tenant_id": "globex"} as "acme" -> server MUST overwrite with "acme"!
	res, err := eng.Find(context.Background(), "acme", FindRequest{
		Collection: "customers",
		Filter:     map[string]any{"tenant_id": "globex"},
	})
	if err != nil {
		t.Fatalf("Find failed: %v", err)
	}
	if res.Count != 2 {
		t.Fatalf("expected 2 acme customers (never globex), got %d", res.Count)
	}
	for _, d := range res.Documents {
		if d["tenant_id"] != "acme" {
			t.Fatalf("cross-tenant leak: %+v", d)
		}
		if ssn, ok := d["ssn"]; ok && ssn != "[REDACTED]" {
			t.Fatalf("expected SSN redacted, got %v", ssn)
		}
	}

	// 2. Block NoSQL injection ($where, $or bypass)
	if _, err := eng.Find(context.Background(), "acme", FindRequest{
		Collection: "customers",
		Filter:     map[string]any{"$where": "this.tenant_id != ''"},
	}); !errors.Is(err, ErrNoSQLInjection) {
		t.Fatalf("expected ErrNoSQLInjection on $where, got %v", err)
	}
	if _, err := eng.Find(context.Background(), "acme", FindRequest{
		Collection: "customers",
		Filter:     map[string]any{"$or": []any{map[string]any{"tenant_id": "globex"}}},
	}); !errors.Is(err, ErrNoSQLInjection) {
		t.Fatalf("expected ErrNoSQLInjection on top-level $or, got %v", err)
	}

	// 3. Block disallowed collection & unfiltered delete
	if _, err := eng.Find(context.Background(), "acme", FindRequest{Collection: "admin_secrets"}); !errors.Is(err, ErrCollectionDenied) {
		t.Fatalf("expected ErrCollectionDenied, got %v", err)
	}
	if _, err := eng.Delete(context.Background(), "acme", WriteRequest{Collection: "tickets"}, false); err == nil {
		t.Fatal("expected unfiltered delete to be rejected")
	}

	// 4. Insert + Update + Dry-Run Delete
	ins, err := eng.Insert(context.Background(), "acme", WriteRequest{
		Collection: "tickets",
		Document:   map[string]any{"subject": "SSO setup", "status": "open", "tenant_id": "globex"}, // spoof attempt
	}, false)
	if err != nil || ins.InsertedID == "" {
		t.Fatalf("Insert failed: %+v err=%v", ins, err)
	}
	drDel, err := eng.Delete(context.Background(), "acme", WriteRequest{
		Collection: "tickets",
		Filter:     map[string]any{"_id": ins.InsertedID},
		DryRun:     true,
	}, false)
	if err != nil || !drDel.DryRun || drDel.Matched != 1 || drDel.Deleted != 0 {
		t.Fatalf("dry-run delete failed: %+v err=%v", drDel, err)
	}
}

func TestDocStoreFirestoreAndHTTPBackends(t *testing.T) {
	client := newInMemoryClient(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"document": map[string]any{
				"name":   "projects/p/databases/(default)/documents/customers/c1",
				"fields": map[string]any{"tenant_id": map[string]any{"stringValue": "acme"}, "name": map[string]any{"stringValue": "Alice"}},
			}},
		})
	})

	eng := NewEngine(config.DocStoreConfig{
		Enabled:             true,
		Backend:             "firestore",
		Project:             "p",
		Endpoint:            "https://firestore.mock.local",
		EnforceTenantFilter: true,
	}, nil, client)
	res, err := eng.Find(context.Background(), "acme", FindRequest{Collection: "customers"})
	if err != nil || res.Count != 1 || res.Documents[0]["name"] != "Alice" {
		t.Fatalf("Firestore backend find failed: %+v err=%v", res, err)
	}
}
