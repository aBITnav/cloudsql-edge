package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/cache"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/finops"
	"github.com/aBITnav/cloudsql-edge/internal/gcp"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/memory"
	"github.com/aBITnav/cloudsql-edge/internal/migrate"
	"github.com/aBITnav/cloudsql-edge/internal/realtime"
	"github.com/aBITnav/cloudsql-edge/internal/seed"
)

// handleAgentCard serves GET /.well-known/agent.json (Google A2A Agent Card discovery).
func (s *Server) handleAgentCard(w http.ResponseWriter, r *http.Request) {
	base := strings.TrimRight(strings.TrimSpace(s.cfg.Server.PublicBaseURL), "/")
	if base == "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		host := r.Host
		if host == "" {
			host = "localhost:8080"
		}
		base = scheme + "://" + host
	}
	writeJSON(w, http.StatusOK, s.a2aSrv.AgentCard(base))
}

// --- Managed Agent Memory Bank & ADK Sessions ---

func (s *Server) handleMemoryPut(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req struct {
		UserID     string         `json:"user_id"`
		Tier       memory.Tier    `json:"tier"`
		Content    string         `json:"content"`
		Metadata   map[string]any `json:"metadata"`
		TTLSeconds int            `json:"ttl_seconds"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	userID := req.UserID
	if userID == "" {
		userID = principal.Subject
	}
	entry, err := s.memStore.Put(r.Context(), tenant, userID, req.Tier, req.Content, req.Metadata, time.Duration(req.TTLSeconds)*time.Second)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, memory.ErrMemoryDisabled) {
			status = http.StatusNotFound
		}
		s.writeError(w, r, status, "MEMORY_ERROR", err.Error(), "", false, "")
		return
	}
	writeJSON(w, http.StatusCreated, entry)
}

func (s *Server) handleMemorySearch(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req struct {
		UserID string      `json:"user_id"`
		Query  string      `json:"query"`
		Tier   memory.Tier `json:"tier"`
		TopK   int         `json:"top_k"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	userID := req.UserID
	if userID == "" {
		userID = principal.Subject
	}
	entries, err := s.memStore.Search(r.Context(), tenant, userID, req.Query, req.Tier, req.TopK)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, memory.ErrMemoryDisabled) {
			status = http.StatusNotFound
		}
		s.writeError(w, r, status, "MEMORY_ERROR", err.Error(), "", false, "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "count": len(entries)})
}

func (s *Server) handleMemoryForget(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	userID := r.URL.Query().Get("user_id")
	if userID == "" {
		userID = principal.Subject
	}
	if err := s.memStore.Forget(tenant, userID, r.PathValue("id")); err != nil {
		s.writeError(w, r, http.StatusNotFound, "MEMORY_NOT_FOUND", err.Error(), "", false, "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "memory_id": r.PathValue("id")})
}

func (s *Server) handleSessionCreate(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req struct {
		AppName string         `json:"app_name"`
		UserID  string         `json:"user_id"`
		State   map[string]any `json:"state"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	userID := req.UserID
	if userID == "" {
		userID = principal.Subject
	}
	sess, err := s.memStore.CreateSession(tenant, userID, req.AppName, req.State)
	if err != nil {
		s.writeError(w, r, http.StatusNotFound, "MEMORY_DISABLED", err.Error(), "", false, "")
		return
	}
	writeJSON(w, http.StatusCreated, sess)
}

func (s *Server) handleSessionGet(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	userID := r.URL.Query().Get("user_id")
	if userID == "" {
		userID = principal.Subject
	}
	sess, err := s.memStore.GetSession(tenant, userID, r.PathValue("id"))
	if err != nil {
		s.writeError(w, r, http.StatusNotFound, "SESSION_NOT_FOUND", err.Error(), "", false, "")
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleSessionAppendEvent(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req struct {
		UserID     string         `json:"user_id"`
		Author     string         `json:"author"`
		Content    string         `json:"content"`
		StateDelta map[string]any `json:"state_delta"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	userID := req.UserID
	if userID == "" {
		userID = principal.Subject
	}
	sess, err := s.memStore.AppendEvent(tenant, userID, r.PathValue("id"), req.Author, req.Content, req.StateDelta)
	if err != nil {
		s.writeError(w, r, http.StatusNotFound, "SESSION_NOT_FOUND", err.Error(), "", false, "")
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleSessionDelete(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	userID := r.URL.Query().Get("user_id")
	if userID == "" {
		userID = principal.Subject
	}
	if err := s.memStore.DeleteSession(tenant, userID, r.PathValue("id")); err != nil {
		s.writeError(w, r, http.StatusNotFound, "SESSION_NOT_FOUND", err.Error(), "", false, "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "session_id": r.PathValue("id")})
}

// --- CloudEvents v1.0 / Eventarc Receiver & Cloud Tasks Dispatcher ---

func (s *Server) handleCloudEvents(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	ce, err := gcp.ParseCloudEvent(r)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_CLOUDEVENT", err.Error(), "Send CloudEvents v1.0 binary headers (ce-*) or structured JSON.", false, "")
		return
	}
	tenant, _ := principal.ClaimValue("tenant_id")
	if tenant == "" {
		tenant = ce.Tenant
	}

	outcome := map[string]any{"accepted": true, "id": ce.ID, "type": ce.Type}
	switch ce.Type {
	case "com.cloudsql.edge.cache.invalidate":
		if rawTags, ok := ce.Data["tags"].([]any); ok {
			var tags []string
			for _, t := range rawTags {
				if ts, ok := t.(string); ok {
					tags = append(tags, ts)
				}
			}
			evicted := s.swrCache.InvalidateTags(tags) + s.semCache.InvalidateTags(tags)
			outcome["evicted"] = evicted
		}
	case "com.cloudsql.edge.cdc.notify":
		ch, _ := ce.Data["channel"].(string)
		if ch != "" {
			_, delivered := s.realtime.Publish(ch, tenant, realtime.CDCEvent{
				Channel:   ch,
				Operation: "NOTIFY",
				Tenant:    tenant,
				Raw:       ce.Data,
				Timestamp: time.Now().UTC(),
			})
			outcome["delivered"] = delivered
		}
	}
	s.recordAudit(r, principal, "cloudevents", ce.Type, ce.Subject, "", "ok", "", 0, 0, 0, 0, false, "")
	writeJSON(w, http.StatusAccepted, outcome)
}

func (s *Server) handleDispatchJob(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req gcp.DispatchJobRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	job, err := s.tasksDisp.Dispatch(r.Context(), tenant, principal.Subject, req)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "JOB_DISPATCH_FAILED", err.Error(), "Verify cloud_tasks.enabled=true and queue configuration.", false, "")
		return
	}
	s.recordAudit(r, principal, "cloud_tasks", "dispatch_job", req.Path, "", "ok", "", 0, 0, 0, 0, false, "")
	writeJSON(w, http.StatusAccepted, job)
}

// --- Backup-Verified Online Migrations ---

func (s *Server) handleMigrationsRun(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req migrate.RunRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	res, err := s.migrator.Run(ctx, s.engine, req)
	if err != nil {
		status := http.StatusUnprocessableEntity
		code := "MIGRATION_FAILED"
		if errors.Is(err, migrate.ErrBackupVerificationFailed) {
			status = http.StatusPreconditionFailed
			code = "BACKUP_VERIFICATION_FAILED"
		} else if errors.Is(err, migrate.ErrMigrationLockHazard) {
			status = http.StatusForbidden
			code = "MIGRATION_LOCK_HAZARD"
		}
		s.recordAudit(r, principal, "migrations", "migrate", strings.Join(req.Statements, "; "), "primary", "blocked", code, 0, 0, 0, 0, req.DryRun, "")
		s.writeError(w, r, status, code, err.Error(), "Verify Cloud SQL backups/PITR or fix DDL lock hazards before retrying.", false, "")
		return
	}
	s.recordAudit(r, principal, "migrations", "migrate", strings.Join(req.Statements, "; "), "primary", "ok", "", res.DurationMS, 0, int64(res.StatementsRun), 0, req.DryRun, "")
	writeJSON(w, http.StatusOK, res)
}

// --- Federated Cloud SQL <-> BigQuery Bridge ---

func (s *Server) handleFederatedQuery(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req gcp.FederatedQueryRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.effectiveTimeout(principal, 0))
	defer cancel()
	res, err := s.bqFed.Query(ctx, tenant, req)
	if err != nil {
		status := http.StatusBadRequest
		code := "FEDERATED_QUERY_ERROR"
		var pe *guardrails.PolicyError
		if errors.As(err, &pe) {
			status = http.StatusForbidden
			code = pe.Code
		}
		s.recordAudit(r, principal, "bigquery", "federated_query", req.SQL, "bigquery", "blocked", code, 0, 0, 0, 0, false, "")
		s.writeError(w, r, status, code, err.Error(), "Federated BigQuery queries must be read-only SELECT statements.", false, "")
		return
	}
	redacted := s.redactor.RedactResultWithContext(res, false, guardrails.ABACContext{Principal: principal, Channel: "bigquery"})
	if redacted > 0 {
		s.metrics.ObservePIIRedacted(redacted)
	}
	s.finops.Record(finops.UsageEvent{
		Tenant:      tenant,
		Principal:   principal.Subject,
		WorkflowID:  r.Header.Get("X-CloudSQL-Workflow-Id"),
		DurationMS:  res.DurationMS,
		RowsScanned: int64(res.RowCount),
	})
	s.recordAudit(r, principal, "bigquery", "federated_query", req.SQL, "bigquery", "ok", "", res.DurationMS, res.RowCount, 0, redacted, false, "")
	writeJSON(w, http.StatusOK, res)
}

// --- Agentic FinOps Attribution ---

func (s *Server) handleFinOpsReport(w http.ResponseWriter, r *http.Request) {
	groupBy := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("group_by")))
	if groupBy == "" {
		groupBy = "tenant"
	}
	buckets := s.finops.Report(groupBy)
	if strings.EqualFold(r.URL.Query().Get("format"), "csv") {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(finops.RenderCSV(buckets)))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":  s.cfg.FinOps.Enabled,
		"group_by": groupBy,
		"buckets":  buckets,
	})
}

// --- PITR Sandbox Anonymizer ---

func (s *Server) handleSandboxAnonymize(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	// Verify sandbox ID is a real tracked ephemeral sandbox (never primary production!).
	found := false
	for _, sbx := range s.sandboxMgr.List() {
		if sbx.ID == id && sbx.Status != "deleted" {
			found = true
			break
		}
	}
	if !found {
		s.writeError(w, r, http.StatusForbidden, "PRODUCTION_ANONYMIZE_FORBIDDEN",
			fmt.Sprintf("id %q is not an active ephemeral PITR sandbox; anonymization is strictly forbidden on primary databases", id),
			"Provision a sandbox first via POST /v1/sandboxes, then anonymize its sbx_* ID.", false, "")
		return
	}
	res, err := seed.AnonymizeSandbox(r.Context(), s.engine, id)
	if err != nil {
		s.writeError(w, r, http.StatusForbidden, "ANONYMIZE_FAILED", err.Error(), "", false, "")
		return
	}
	s.recordAudit(r, principal, "sandbox", "anonymize", id, "sandbox", "ok", "", 0, 0, int64(res.StatementsRun), 0, false, "")
	writeJSON(w, http.StatusOK, res)
}

// --- Synthesized Index Recommendations ---

func (s *Server) handleIndexRecommendations(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	fks, _ := s.engine.ForeignKeys(ctx)
	slow, _ := s.engine.SlowQueries(ctx, 15)
	recs := guardrails.RecommendIndexes(s.engine.Dialect(), fks, slow, s.planMonitor.Regressions())
	writeJSON(w, http.StatusOK, map[string]any{
		"dialect":         s.engine.Dialect(),
		"recommendations": recs,
		"count":           len(recs),
	})
}

// --- Zero-Downtime Hot-Reload Admin Endpoint ---

func (s *Server) handleAdminReload(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req struct {
		RotateKey *config.SigningKey `json:"rotate_key,omitempty"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	if req.RotateKey != nil {
		if err := s.auth.RotateSigningKey(*req.RotateKey, 2); err != nil {
			s.writeError(w, r, http.StatusBadRequest, "KEY_ROTATION_FAILED", err.Error(), "", false, "")
			return
		}
		s.recordAudit(r, principal, "admin", "rotate_signing_key", req.RotateKey.KeyID, "", "ok", "", 0, 0, 0, 0, false, "")
		writeJSON(w, http.StatusOK, map[string]any{"reloaded": true, "rotated_kid": req.RotateKey.KeyID})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reloaded": true})
}

// SetMigrator overrides the migration runner (useful for injecting MockBackupVerifier in tests).
func (s *Server) SetMigrator(m *migrate.Runner) {
	if m != nil {
		s.migrator = m
	}
}

// SemanticCache returns the gateway's tenant-scoped semantic cache.
func (s *Server) SemanticCache() *cache.SemanticCache { return s.semCache }

// FinOps returns the gateway's Agentic FinOps tracker.
func (s *Server) FinOps() *finops.Tracker { return s.finops }

// Router returns the gateway's multi-DB / multi-replica Router.
func (s *Server) Router() *db.Router { return s.router }
