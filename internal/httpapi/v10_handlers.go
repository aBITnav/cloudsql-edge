package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/approvals"
	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/metricslayer"
	"github.com/aBITnav/cloudsql-edge/internal/realtime"
	"github.com/aBITnav/cloudsql-edge/internal/sandbox"
)

type revertApprovalDTO struct {
	RevertSQL    string `json:"revert_sql,omitempty"`
	RevertParams []any  `json:"revert_params,omitempty"`
}

type createSandboxDTO struct {
	PointInTime string `json:"point_in_time,omitempty"`
	TTLSeconds  int    `json:"ttl_seconds,omitempty"`
}

type queryMetricDTO struct {
	Params   map[string]any `json:"params,omitempty"`
	Database string         `json:"database,omitempty"`
}

type publishEventDTO struct {
	Channel string `json:"channel"`
	Payload any    `json:"payload"`
}

// resolveEngine resolves a multi-DB profile by request body field or X-CloudSQL-Database header
// while enforcing per-principal allowed_databases isolation.
func (s *Server) resolveEngine(r *http.Request, bodyDB string) (db.Engine, string, error) {
	dbName := bodyDB
	if dbName == "" {
		dbName = r.Header.Get("X-CloudSQL-Database")
	}
	if dbName == "" {
		dbName = "default"
	}
	principal, _ := auth.PrincipalFromContext(r.Context())
	if !principal.CanAccessDatabase(dbName) {
		return nil, dbName, errDatabaseForbidden
	}
	eng, err := s.router.Resolve(dbName)
	return eng, dbName, err
}

var errDatabaseForbidden = errors.New("principal is not authorized to access requested database profile")

func (s *Server) writeEngineResolveError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errDatabaseForbidden) {
		s.writeError(w, r, http.StatusForbidden, "DATABASE_FORBIDDEN", err.Error(), "Mint a token with this database included in allowed_databases.", false, "")
		return
	}
	s.writeError(w, r, http.StatusNotFound, "DATABASE_NOT_FOUND", err.Error(), "Check GET /v1/capabilities for configured database profiles.", false, "")
}

// handleApprovalRevert implements 1-click post-approval undo (POST /v1/approvals/{id}/revert).
func (s *Server) handleApprovalRevert(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	var req revertApprovalDTO
	if r.Body != nil && r.ContentLength != 0 {
		if err := s.decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Optionally provide { revert_sql, revert_params }.", false, "")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()

	prop, err := s.approvals.Revert(ctx, id, principal.Subject, req.RevertSQL, req.RevertParams, s.engine, s.cfg.Guardrails.DefaultMaxRows)
	if err != nil {
		switch {
		case errors.Is(err, approvals.ErrApprovalNotFound):
			s.writeError(w, r, http.StatusNotFound, "APPROVAL_NOT_FOUND", err.Error(), "", false, "")
		case errors.Is(err, approvals.ErrRevertUnsupported):
			s.writeError(w, r, http.StatusConflict, "REVERT_UNAVAILABLE", err.Error(), "Proposal must be in 'approved' state and have revert_sql configured (or supplied in request body).", false, "")
		default:
			s.writeDBError(w, r, err)
		}
		return
	}
	s.recordAudit(r, principal, "approval", "revert:"+id, prop.RevertSQL, "primary", "ok", "", 0, 0, 1, 0, false, "")
	writeJSON(w, http.StatusOK, prop)
}

// handleSandboxesList lists active ephemeral Cloud SQL PITR clone sandboxes.
func (s *Server) handleSandboxesList(w http.ResponseWriter, _ *http.Request) {
	list := s.sandboxMgr.List()
	writeJSON(w, http.StatusOK, map[string]any{"sandboxes": list, "count": len(list)})
}

// handleSandboxCreate provisions a TTL-bounded PITR clone sandbox via Cloud SQL Admin API.
func (s *Server) handleSandboxCreate(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req createSandboxDTO
	if r.Body != nil && r.ContentLength != 0 {
		if err := s.decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Provide optional { point_in_time, ttl_seconds }.", false, "")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	inst, err := s.sandboxMgr.Create(ctx, principal.Subject, req.PointInTime, time.Duration(req.TTLSeconds)*time.Second)
	if err != nil {
		switch {
		case errors.Is(err, sandbox.ErrSandboxDisabled):
			s.writeError(w, r, http.StatusNotFound, "SANDBOX_DISABLED", err.Error(), "Enable sandbox.enabled in cloudsql-edge.yaml.", false, "")
		case errors.Is(err, sandbox.ErrSandboxCapacity):
			s.writeError(w, r, http.StatusTooManyRequests, "SANDBOX_CAPACITY_REACHED", err.Error(), "Delete an existing sandbox before creating another.", true, "")
		default:
			s.writeError(w, r, http.StatusBadGateway, "SANDBOX_CLONE_FAILED", err.Error(), "Verify Cloud SQL Admin API permissions (roles/cloudsql.admin) and PITR enabled.", false, "")
		}
		return
	}
	writeJSON(w, http.StatusCreated, inst)
}

// handleSandboxDelete destroys an ephemeral Cloud SQL sandbox immediately.
func (s *Server) handleSandboxDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	inst, err := s.sandboxMgr.Delete(ctx, id)
	if err != nil {
		if errors.Is(err, sandbox.ErrSandboxNotFound) {
			s.writeError(w, r, http.StatusNotFound, "SANDBOX_NOT_FOUND", err.Error(), "", false, "")
			return
		}
		s.writeError(w, r, http.StatusBadGateway, "SANDBOX_DELETE_FAILED", err.Error(), "", false, "")
		return
	}
	writeJSON(w, http.StatusOK, inst)
}

// handleMetricsCatalog lists verified business KPIs from the Semantic Layer.
func (s *Server) handleMetricsCatalog(w http.ResponseWriter, _ *http.Request) {
	list := s.metricsCat.List()
	writeJSON(w, http.StatusOK, map[string]any{"metrics": list, "count": len(list)})
}

// handleMetricQuery executes a vetted business KPI query with RLS and claim injection.
func (s *Server) handleMetricQuery(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	metricName := r.PathValue("name")
	var req queryMetricDTO
	if r.Body != nil && r.ContentLength != 0 {
		if err := s.decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Provide optional { params: {...}, database }.", false, "")
			return
		}
	}
	engine, _, err := s.resolveEngine(r, req.Database)
	if err != nil {
		s.writeEngineResolveError(w, r, err)
		return
	}
	sessionVars, rlsErr := principal.ResolveRLSSessionVars(s.cfg.Database.RLS)
	if rlsErr != nil {
		s.writeError(w, r, http.StatusForbidden, "RLS_CLAIM_MISSING", rlsErr.Error(), "", false, "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.effectiveTimeout(principal, 0))
	defer cancel()

	res, err := s.metricsCat.Execute(ctx, engine, principal, metricName, req.Params, sessionVars, s.cfg.Guardrails.DefaultMaxRows)
	if err != nil {
		if errors.Is(err, metricslayer.ErrMetricNotFound) {
			s.writeError(w, r, http.StatusNotFound, "METRIC_NOT_FOUND", err.Error(), "Call GET /v1/metrics-catalog to discover verified KPIs.", false, "")
			return
		}
		s.writeError(w, r, http.StatusBadRequest, "METRIC_QUERY_FAILED", err.Error(), "", false, "")
		return
	}
	s.redactor.RedactResult(res, false)
	writeJSON(w, http.StatusOK, map[string]any{"metric": metricName, "result": res})
}

// handleRealtimeEvents streams tenant-scoped SSE events for a subscribed channel (GET /v1/events?channel=...).
func (s *Server) handleRealtimeEvents(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	channel := r.URL.Query().Get("channel")
	tenant, _ := principal.ClaimValue("tenant_id")

	ch, unsub, err := s.realtime.Subscribe(channel, tenant)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, realtime.ErrRealtimeDisabled) {
			status = http.StatusNotFound
		} else if errors.Is(err, realtime.ErrSubscriberCapacity) {
			status = http.StatusServiceUnavailable
		}
		s.writeError(w, r, status, "REALTIME_SUBSCRIBE_FAILED", err.Error(), "Provide ?channel=<allowed_channel>.", false, "")
		return
	}
	defer unsub()

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, canFlush := w.(http.Flusher)
	_, _ = fmt.Fprintf(w, ": connected channel=%s\n\n", channel)
	if canFlush {
		flusher.Flush()
	}

	// Optional `?once=true` supports bounded SSE reads in short-lived serverless tests/probes.
	onceMode := r.URL.Query().Get("once") == "true"
	hb := time.NewTicker(s.realtime.HeartbeatInterval())
	defer hb.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}
			_, _ = io.WriteString(w, realtime.FormatSSE(msg))
			if canFlush {
				flusher.Flush()
			}
			if onceMode {
				return
			}
		case <-hb.C:
			_, _ = io.WriteString(w, ": heartbeat\n\n")
			if canFlush {
				flusher.Flush()
			}
		}
	}
}

// handleRealtimePublish pushes an event into a realtime SSE channel (bridging app/DB triggers to SSE subscribers).
func (s *Server) handleRealtimePublish(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req publishEventDTO
	if err := s.decodeJSON(w, r, &req); err != nil || req.Channel == "" {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "provide { channel, payload }", "", false, "")
		return
	}
	tenant, _ := principal.ClaimValue("tenant_id")
	msg, delivered := s.realtime.Publish(req.Channel, tenant, req.Payload)
	writeJSON(w, http.StatusOK, map[string]any{
		"event":     msg,
		"delivered": delivered,
	})
}
