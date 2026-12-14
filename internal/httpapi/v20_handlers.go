package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/approvals"
	"github.com/aBITnav/cloudsql-edge/internal/audit"
	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/graphql"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/realtime"
)

// handleOAuthProtectedResource implements RFC 9728 OAuth 2.0 Protected Resource Metadata
// required by MCP 2026 remote HTTP clients for 1-click OAuth 2.1 + RFC 8707 SSO discovery.
func (s *Server) handleOAuthProtectedResource(w http.ResponseWriter, r *http.Request) {
	resourceURL := strings.TrimRight(strings.TrimSpace(s.cfg.Auth.OAuth21.ResourceURL), "/")
	if resourceURL == "" {
		resourceURL = strings.TrimRight(strings.TrimSpace(s.cfg.Server.PublicBaseURL), "/")
	}
	if resourceURL == "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		host := r.Host
		if host == "" {
			host = "localhost:8080"
		}
		resourceURL = scheme + "://" + host
	}
	authServers := s.cfg.Auth.OAuth21.AuthorizationServers
	if len(authServers) == 0 {
		authServers = []string{"https://accounts.google.com"}
	}
	scopes := s.cfg.Auth.OAuth21.ScopesSupported
	if len(scopes) == 0 {
		scopes = []string{auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeTx, auth.ScopeMCP, auth.ScopeApprove}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 resourceURL,
		"authorization_servers":    authServers,
		"scopes_supported":         scopes,
		"bearer_methods_supported": []string{"header"},
		"resource_documentation":   resourceURL + "/llms.txt",
		"mcp_endpoint":             resourceURL + "/mcp",
		"rfc8707_audience_strict":  s.cfg.Auth.OAuth21.RequireResourceAudience,
	})
}

// handleGraphQL executes auto-generated GraphQL queries, Relay connections, FK-batched nested joins,
// introspection, and mutations strictly over allowlisted REST entities with RLS & conditional DDM.
func (s *Server) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	if s.gqlEngine == nil || !s.cfg.GraphQL.Enabled {
		s.writeError(w, r, http.StatusNotFound, "GRAPHQL_DISABLED", "GraphQL endpoint is disabled", "Enable graphql.enabled=true and configure rest.entities.", false, "")
		return
	}
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	release, bErr := s.bulkhead.Acquire(tenant)
	if bErr != nil {
		s.metrics.ObserveBulkheadRejected()
		w.Header().Set("Retry-After", strconv.Itoa(s.bulkhead.RetryAfterSeconds()))
		s.writeError(w, r, http.StatusServiceUnavailable, "BULKHEAD_EXHAUSTED", bErr.Error(), "Retry after Retry-After seconds or reduce concurrent queries per tenant.", true, "")
		return
	}
	defer release()

	engine, dbName, err := s.resolveEngine(r, "")
	if err != nil {
		code := "UNKNOWN_DATABASE"
		status := http.StatusNotFound
		if strings.Contains(err.Error(), "not permitted") {
			code = "DATABASE_FORBIDDEN"
			status = http.StatusForbidden
		}
		s.writeError(w, r, status, code, err.Error(), "Pass an allowed database profile name.", false, "")
		return
	}

	sessionVars, rlsErr := principal.ResolveRLSSessionVars(s.cfg.Database.RLS)
	if rlsErr != nil {
		s.writeError(w, r, http.StatusForbidden, "RLS_CLAIM_MISSING", rlsErr.Error(), "Authenticate with required RLS claims.", false, "")
		return
	}

	var req graphql.Request
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Provide a GraphQL JSON payload: {\"query\": \"...\"}.", false, "")
		return
	}

	start := time.Now()
	qCtx, cancel := context.WithTimeout(r.Context(), s.effectiveTimeout(principal, 0))
	defer cancel()

	resp, didWrite, piiCount := s.gqlEngine.Execute(qCtx, engine, principal, sessionVars, req)
	if piiCount > 0 {
		s.metrics.ObservePIIRedacted(piiCount)
	}
	if didWrite {
		bm := s.router.RecordWrite(dbName, principal.Subject)
		w.Header().Set("X-CloudSQL-Bookmark", bm)
	}
	st := "ok"
	errCode := ""
	if len(resp.Errors) > 0 {
		st = "error"
		errCode = resp.Errors[0].Code
	}
	s.recordAudit(r, principal, "graphql", "graphql", req.Query, "primary", st, errCode,
		float64(time.Since(start).Microseconds())/1000.0, 0, 0, piiCount, false, "")
	writeJSON(w, http.StatusOK, resp)
}

// handlePlanRegressions returns detected EXPLAIN plan regressions & recorded golden baselines.
func (s *Server) handlePlanRegressions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":     s.cfg.Guardrails.PlanMonitor.Enabled,
		"regressions": s.planMonitor.Regressions(),
		"baselines":   s.planMonitor.Baselines(),
	})
}

// handleApprovalCard renders a ChatOps Slack Block Kit, GitHub Markdown, or MCP Elicitation card
// for a pending approval proposal.
func (s *Server) handleApprovalCard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	list, err := s.approvals.List(r.Context(), "")
	if err != nil {
		s.writeDBError(w, r, err)
		return
	}
	var found *approvals.Proposal
	for _, p := range list {
		if p.ID == id {
			found = p
			break
		}
	}
	if found == nil {
		s.writeError(w, r, http.StatusNotFound, "APPROVAL_NOT_FOUND", fmt.Sprintf("approval %q not found", id), "", false, "")
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	base := s.cfg.Server.PublicBaseURL
	switch format {
	case "slack":
		writeJSON(w, http.StatusOK, approvals.BuildSlackCard(found, base+"/v1/approvals/callback"))
	case "github":
		writeJSON(w, http.StatusOK, map[string]any{
			"approval_id": found.ID,
			"markdown":    approvals.BuildGitHubComment(found, base),
		})
	default: // "elicitation"
		writeJSON(w, http.StatusOK, approvals.BuildMCPElicitation(found))
	}
}

// handleApprovalCallback processes signed ChatOps / MCP Elicitation approve/reject callbacks.
func (s *Server) handleApprovalCallback(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req struct {
		ApprovalID    string `json:"approval_id"`
		ApprovalToken string `json:"approval_token"`
		Decision      string `json:"decision"` // "approve" | "reject"
		Reason        string `json:"reason"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Send approval_id, approval_token, and decision ('approve'|'reject').", false, "")
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Decision)) {
	case "approve":
		ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.MaxQueryTimeout)
		defer cancel()
		prop, err := s.approvals.Approve(ctx, req.ApprovalID, principal.Subject, req.ApprovalToken, s.engine, s.cfg.Guardrails.DefaultMaxRows)
		if err != nil {
			s.writeError(w, r, http.StatusConflict, "APPROVAL_CALLBACK_FAILED", err.Error(), "", false, "")
			return
		}
		writeJSON(w, http.StatusOK, prop)
	case "reject":
		prop, err := s.approvals.Reject(r.Context(), req.ApprovalID, principal.Subject, req.Reason)
		if err != nil {
			s.writeError(w, r, http.StatusConflict, "APPROVAL_CALLBACK_FAILED", err.Error(), "", false, "")
			return
		}
		writeJSON(w, http.StatusOK, prop)
	default:
		s.writeError(w, r, http.StatusBadRequest, "INVALID_DECISION", "decision must be 'approve' or 'reject'", "", false, "")
	}
}

// PlanMonitor returns the gateway's EXPLAIN plan regression monitor (for tests/instrumentation).
func (s *Server) PlanMonitor() *guardrails.PlanMonitor { return s.planMonitor }

// Bulkhead returns the gateway's per-tenant concurrency bulkhead limiter.
func (s *Server) Bulkhead() *BulkheadLimiter { return s.bulkhead }

// Redactor returns the gateway's conditional PII redactor.
func (s *Server) Redactor() *guardrails.Redactor { return s.redactor }

// Quota returns the gateway's cumulative work quota tracker.
func (s *Server) Quota() *guardrails.QuotaTracker { return s.quota }

// AuditLog returns the gateway's immutable audit logger.
func (s *Server) AuditLog() *audit.Logger { return s.auditLog }

// CDCBridge returns the gateway's Postgres LISTEN/NOTIFY & CDC fan-out bridge.
func (s *Server) CDCBridge() *realtime.CDCBridge { return s.cdcBridge }
