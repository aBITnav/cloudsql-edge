package httpapi

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/docstore"
	"github.com/aBITnav/cloudsql-edge/internal/finops"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/kv"
	"github.com/aBITnav/cloudsql-edge/internal/mcp"
	"github.com/aBITnav/cloudsql-edge/internal/memory"
	"github.com/aBITnav/cloudsql-edge/internal/olap"
)

// --- Governed Redis / Valkey / Memorystore / ElastiCache / Azure Cache Endpoints ---

func (s *Server) handleKVGet(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req struct {
		Key string `json:"key"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	res, err := s.kvEngine.Get(r.Context(), tenant, req.Key)
	if err != nil {
		s.writeKVError(w, r, principal, "GET", req.Key, err)
		return
	}
	s.recordAudit(r, principal, "kv", "GET", res.Key, "kv", "ok", "", float64(res.DurationMS), 1, 0, res.Redacted, false, "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleKVSet(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req struct {
		Key        string `json:"key"`
		Value      string `json:"value"`
		TTLSeconds int    `json:"ttl_seconds,omitempty"`
		DryRun     bool   `json:"dry_run,omitempty"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	if s.cfg.KV.RequireApprovalWrites && !req.DryRun && s.approvals != nil {
		preview, pErr := s.kvEngine.Set(r.Context(), tenant, req.Key, req.Value, req.TTLSeconds, true, principal.ReadOnly)
		if pErr != nil {
			s.writeKVError(w, r, principal, "SET", req.Key, pErr)
			return
		}
		prop, aErr := s.approvals.Propose(r.Context(), principal.Subject, "kv_set", "KV SET "+preview.Key, []any{req.Key, req.Value}, nil, &db.QueryResult{
			Rows: []map[string]any{{"command": "SET", "key": preview.Key, "dry_run": true}}, RowCount: 1,
		})
		if aErr != nil {
			s.writeError(w, r, http.StatusInternalServerError, "APPROVAL_ERROR", aErr.Error(), "", false, "")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":          "pending_approval",
			"approval_id":     prop.ID,
			"approval_token":  prop.ApprovalToken,
			"dry_run_preview": preview,
		})
		return
	}
	res, err := s.kvEngine.Set(r.Context(), tenant, req.Key, req.Value, req.TTLSeconds, req.DryRun, principal.ReadOnly)
	if err != nil {
		s.writeKVError(w, r, principal, "SET", req.Key, err)
		return
	}
	s.recordAudit(r, principal, "kv", "SET", res.Key, "kv", "ok", "", float64(res.DurationMS), 0, 1, res.Redacted, req.DryRun, "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleKVDelete(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req struct {
		Key    string `json:"key"`
		DryRun bool   `json:"dry_run,omitempty"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	if s.cfg.KV.RequireApprovalWrites && !req.DryRun && s.approvals != nil {
		preview, pErr := s.kvEngine.Delete(r.Context(), tenant, req.Key, true, principal.ReadOnly)
		if pErr != nil {
			s.writeKVError(w, r, principal, "DEL", req.Key, pErr)
			return
		}
		prop, aErr := s.approvals.Propose(r.Context(), principal.Subject, "kv_delete", "KV DEL "+preview.Key, []any{req.Key}, nil, &db.QueryResult{
			Rows: []map[string]any{{"command": "DEL", "key": preview.Key, "dry_run": true}}, RowCount: 1,
		})
		if aErr != nil {
			s.writeError(w, r, http.StatusInternalServerError, "APPROVAL_ERROR", aErr.Error(), "", false, "")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":          "pending_approval",
			"approval_id":     prop.ID,
			"approval_token":  prop.ApprovalToken,
			"dry_run_preview": preview,
		})
		return
	}
	res, err := s.kvEngine.Delete(r.Context(), tenant, req.Key, req.DryRun, principal.ReadOnly)
	if err != nil {
		s.writeKVError(w, r, principal, "DEL", req.Key, err)
		return
	}
	s.recordAudit(r, principal, "kv", "DEL", res.Key, "kv", "ok", "", float64(res.DurationMS), 0, 1, 0, req.DryRun, "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleKVScan(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	pattern := r.URL.Query().Get("pattern")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	res, err := s.kvEngine.Scan(r.Context(), tenant, pattern, limit)
	if err != nil {
		s.writeKVError(w, r, principal, "SCAN", pattern, err)
		return
	}
	s.recordAudit(r, principal, "kv", "SCAN", res.Prefix+pattern, "kv", "ok", "", float64(res.DurationMS), res.Count, 0, 0, false, "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleKVCommand(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
		DryRun  bool     `json:"dry_run,omitempty"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	if kv.IsWriteCommand(req.Command) && !principal.HasScope(auth.ScopeQueryWrite) {
		s.writeError(w, r, http.StatusForbidden, "INSUFFICIENT_SCOPE", "write KV commands require query:write scope", "", false, "")
		return
	}
	res, err := s.kvEngine.Execute(r.Context(), tenant, req.Command, req.Args, req.DryRun, principal.ReadOnly)
	if err != nil {
		s.writeKVError(w, r, principal, req.Command, "", err)
		return
	}
	s.recordAudit(r, principal, "kv", res.Command, res.Key, "kv", "ok", "", float64(res.DurationMS), 1, 0, res.Redacted, req.DryRun, "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) writeKVError(w http.ResponseWriter, r *http.Request, principal auth.Principal, cmd, key string, err error) {
	status := http.StatusBadRequest
	code := "KV_ERROR"
	switch {
	case errors.Is(err, kv.ErrKVDisabled):
		status = http.StatusNotFound
		code = "KV_DISABLED"
	case errors.Is(err, kv.ErrCommandBlocked):
		status = http.StatusForbidden
		code = "KV_COMMAND_BLOCKED"
	case errors.Is(err, kv.ErrTenantViolation):
		status = http.StatusForbidden
		code = "KV_TENANT_VIOLATION"
	case errors.Is(err, kv.ErrReadOnlyViolation):
		status = http.StatusForbidden
		code = "KV_READ_ONLY"
	}
	s.recordAudit(r, principal, "kv", cmd, key, "kv", "blocked", code, 0, 0, 0, 0, false, "")
	s.writeError(w, r, status, code, err.Error(), "Ensure the Redis command is allowlisted and key belongs to your tenant prefix.", false, "")
}

// --- Governed Document Store Endpoints (Firestore / MongoDB Data API / Cosmos / Mock) ---

func (s *Server) handleDocCollections(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":     s.docEngine.Enabled(),
		"collections": s.docEngine.Collections(),
	})
}

func (s *Server) handleDocFind(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req docstore.FindRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	res, err := s.docEngine.Find(r.Context(), tenant, req)
	if err != nil {
		s.writeDocError(w, r, principal, "find", req.Collection, err)
		return
	}
	s.recordAudit(r, principal, "docstore", "find", req.Collection, "docstore", "ok", "", float64(res.DurationMS), res.Count, 0, res.Redacted, false, "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDocInsert(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req docstore.WriteRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	res, err := s.docEngine.Insert(r.Context(), tenant, req, principal.ReadOnly)
	if err != nil {
		s.writeDocError(w, r, principal, "insert", req.Collection, err)
		return
	}
	s.recordAudit(r, principal, "docstore", "insert", req.Collection, "docstore", "ok", "", float64(res.DurationMS), 0, int64(res.Modified), 0, req.DryRun, "")
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleDocUpdate(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req docstore.WriteRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	if s.cfg.DocStore.RequireApprovalWrites && !req.DryRun && s.approvals != nil {
		drReq := req
		drReq.DryRun = true
		preview, pErr := s.docEngine.Update(r.Context(), tenant, drReq, principal.ReadOnly)
		if pErr != nil {
			s.writeDocError(w, r, principal, "update", req.Collection, pErr)
			return
		}
		prop, aErr := s.approvals.Propose(r.Context(), principal.Subject, "doc_update", "DOC UPDATE "+req.Collection, nil, nil, &db.QueryResult{
			Rows: []map[string]any{{"operation": "update", "collection": req.Collection, "matched": preview.Matched}}, RowCount: 1,
		})
		if aErr != nil {
			s.writeError(w, r, http.StatusInternalServerError, "APPROVAL_ERROR", aErr.Error(), "", false, "")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":          "pending_approval",
			"approval_id":     prop.ID,
			"approval_token":  prop.ApprovalToken,
			"dry_run_preview": preview,
		})
		return
	}
	res, err := s.docEngine.Update(r.Context(), tenant, req, principal.ReadOnly)
	if err != nil {
		s.writeDocError(w, r, principal, "update", req.Collection, err)
		return
	}
	s.recordAudit(r, principal, "docstore", "update", req.Collection, "docstore", "ok", "", float64(res.DurationMS), 0, int64(res.Modified), 0, req.DryRun, "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDocDelete(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req docstore.WriteRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	if s.cfg.DocStore.RequireApprovalWrites && !req.DryRun && s.approvals != nil {
		drReq := req
		drReq.DryRun = true
		preview, pErr := s.docEngine.Delete(r.Context(), tenant, drReq, principal.ReadOnly)
		if pErr != nil {
			s.writeDocError(w, r, principal, "delete", req.Collection, pErr)
			return
		}
		prop, aErr := s.approvals.Propose(r.Context(), principal.Subject, "doc_delete", "DOC DELETE "+req.Collection, nil, nil, &db.QueryResult{
			Rows: []map[string]any{{"operation": "delete", "collection": req.Collection, "matched": preview.Matched}}, RowCount: 1,
		})
		if aErr != nil {
			s.writeError(w, r, http.StatusInternalServerError, "APPROVAL_ERROR", aErr.Error(), "", false, "")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":          "pending_approval",
			"approval_id":     prop.ID,
			"approval_token":  prop.ApprovalToken,
			"dry_run_preview": preview,
		})
		return
	}
	res, err := s.docEngine.Delete(r.Context(), tenant, req, principal.ReadOnly)
	if err != nil {
		s.writeDocError(w, r, principal, "delete", req.Collection, err)
		return
	}
	s.recordAudit(r, principal, "docstore", "delete", req.Collection, "docstore", "ok", "", float64(res.DurationMS), 0, int64(res.Deleted), 0, req.DryRun, "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) writeDocError(w http.ResponseWriter, r *http.Request, principal auth.Principal, op, col string, err error) {
	status := http.StatusBadRequest
	code := "DOCSTORE_ERROR"
	switch {
	case errors.Is(err, docstore.ErrDocStoreDisabled):
		status = http.StatusNotFound
		code = "DOCSTORE_DISABLED"
	case errors.Is(err, docstore.ErrCollectionDenied), errors.Is(err, docstore.ErrNoSQLInjection), errors.Is(err, docstore.ErrTenantFilterMissing), errors.Is(err, docstore.ErrDocReadOnly):
		status = http.StatusForbidden
		code = "DOCSTORE_GUARDRAIL_BLOCKED"
	}
	s.recordAudit(r, principal, "docstore", op, col, "docstore", "blocked", code, 0, 0, 0, 0, false, "")
	s.writeError(w, r, status, code, err.Error(), "Use an allowlisted collection, safe filter operators, and a verified tenant_id claim.", false, "")
}

// --- Governed ClickHouse / Multi-Cloud OLAP Endpoint ---

func (s *Server) handleOLAPQuery(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req olap.QueryRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	res, err := s.olapEngine.Query(r.Context(), tenant, req)
	if err != nil {
		status := http.StatusBadRequest
		code := "OLAP_QUERY_ERROR"
		var pe *guardrails.PolicyError
		if errors.As(err, &pe) {
			status = http.StatusForbidden
			code = pe.Code
		} else if errors.Is(err, olap.ErrOLAPDisabled) {
			status = http.StatusNotFound
			code = "OLAP_DISABLED"
		}
		s.recordAudit(r, principal, "olap", "query", req.SQL, "olap", "blocked", code, 0, 0, 0, 0, false, "")
		s.writeError(w, r, status, code, err.Error(), "OLAP endpoint accepts single read-only SELECT statements.", false, "")
		return
	}
	redacted := s.redactor.RedactResultWithContext(res, false, guardrails.ABACContext{Principal: principal, Channel: "olap"})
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
	s.recordAudit(r, principal, "olap", "query", req.SQL, string(res.Target), "ok", "", res.DurationMS, res.RowCount, 0, redacted, false, "")
	writeJSON(w, http.StatusOK, res)
}

// --- Embeddable In-Process Accessors for pkg/edge and pkg/adk (Zero-CLI Import Mode) ---

func (s *Server) Engine() db.Engine               { return s.engine }
func (s *Server) Authenticator() *auth.Authenticator { return s.auth }
func (s *Server) KV() *kv.Engine                  { return s.kvEngine }
func (s *Server) DocStore() *docstore.Engine      { return s.docEngine }
func (s *Server) OLAP() *olap.Engine              { return s.olapEngine }
func (s *Server) Memory() *memory.Store           { return s.memStore }
func (s *Server) MCPServer() *mcp.Server          { return s.mcpSrv }
