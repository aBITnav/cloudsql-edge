package graphql

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

func TestGraphQLQueriesRelayConnectionsBatchedJoinsAndMutations(t *testing.T) {
	ctx := context.Background()
	eng := db.NewMockEngine()
	redactor := guardrails.NewRedactor(config.PIIConfig{
		Enabled:     true,
		ApplyToHTTP: true,
		Columns: []config.ColumnPolicy{
			{Column: "users.email", Action: "allow", When: "attr.role == 'billing_admin'"},
			{Column: "users.email", Action: "mask"},
		},
	})
	gql := NewEngine(
		config.GraphQLConfig{Enabled: true, MaxDepth: 5, MaxComplexity: 50, EnableIntrospection: true},
		config.RESTConfig{
			Enabled: true,
			Entities: []config.RESTEntityConfig{
				{
					Name:           "users",
					Table:          "users",
					PrimaryKey:     "id",
					Columns:        []string{"id", "email", "name", "active"},
					WritableFields: []string{"name", "active"},
					AllowMethods:   []string{"GET", "PATCH", "POST"},
				},
				{
					Name:         "orders",
					Table:        "orders",
					PrimaryKey:   "id",
					Columns:      []string{"id", "user_id", "total_cents", "status"},
					AllowMethods: []string{"GET"},
				},
			},
		},
		redactor,
	)

	supportPrincipal := auth.Principal{
		Subject:    "sup-1",
		Scopes:     []string{auth.ScopeQueryRead, auth.ScopeQueryWrite},
		Attributes: map[string]string{"tenant_id": "acme", "role": "support_l1"},
	}
	rls := map[string]string{"app.current_tenant": "acme"}

	// 1. Introspection
	intro, _, _ := gql.Execute(ctx, eng, supportPrincipal, rls, Request{Query: `{ __schema { queryType { name } types { name } } }`})
	if len(intro.Errors) > 0 || intro.Data["__schema"] == nil {
		t.Fatalf("introspection failed: %+v", intro)
	}

	// 2. Collection query with conditional DDM masking
	res, _, pii := gql.Execute(ctx, eng, supportPrincipal, rls, Request{Query: `{ users(limit: 5) { id email name } }`})
	if len(res.Errors) > 0 || pii == 0 {
		t.Fatalf("expected masked users rows, got pii=%d res=%+v", pii, res)
	}
	rawUsers, _ := json.Marshal(res.Data)
	if !strings.Contains(string(rawUsers), "a***@example.com") || strings.Contains(string(rawUsers), "alice@example.com") {
		t.Fatalf("expected support role email masked, got: %s", string(rawUsers))
	}

	// 3. Relay Cursor Connection
	connRes, _, _ := gql.Execute(ctx, eng, supportPrincipal, rls, Request{
		Query: `{ usersConnection(first: 1) { edges { cursor node { id name } } pageInfo { hasNextPage endCursor } } }`,
	})
	rawConn, _ := json.Marshal(connRes)
	if len(connRes.Errors) > 0 || !strings.Contains(string(rawConn), `"hasNextPage":true`) {
		t.Fatalf("unexpected Relay connection result: %s", string(rawConn))
	}

	// 4. Batched FK nested relation (orders -> user, zero N+1)
	joinRes, _, _ := gql.Execute(ctx, eng, supportPrincipal, rls, Request{
		Query: `{ orders(limit: 5) { id total_cents user { id email } } }`,
	})
	rawJoin, _ := json.Marshal(joinRes)
	if len(joinRes.Errors) > 0 || !strings.Contains(string(rawJoin), "a***@example.com") {
		t.Fatalf("expected batched FK join with masked user email, got: %s", string(rawJoin))
	}

	// 5. Max depth protection
	deepRes, _, _ := gql.Execute(ctx, eng, supportPrincipal, rls, Request{
		Query: `{ a { b { c { d { e { f } } } } } }`,
	})
	if len(deepRes.Errors) == 0 || deepRes.Errors[0].Code != "MAX_DEPTH_EXCEEDED" {
		t.Fatalf("expected MAX_DEPTH_EXCEEDED, got: %+v", deepRes)
	}

	// 6. Mutation respects writable_fields allowlist
	badMut, _, _ := gql.Execute(ctx, eng, supportPrincipal, rls, Request{
		Query: `mutation { updateUser(id: 1, input: { email: "hacked@evil.com" }) { id } }`,
	})
	if len(badMut.Errors) == 0 || !strings.Contains(badMut.Errors[0].Message, "not writable") {
		t.Fatalf("expected non-writable field rejection, got: %+v", badMut)
	}

	okMut, didWrite, _ := gql.Execute(ctx, eng, supportPrincipal, rls, Request{
		Query: `mutation { updateUser(id: 1, input: { name: "Alice GQL" }) { id name } }`,
	})
	if len(okMut.Errors) > 0 || !didWrite {
		t.Fatalf("expected successful mutation, got didWrite=%v res=%+v", didWrite, okMut)
	}
}
