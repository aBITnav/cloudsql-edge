package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/finops"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/polyglot"
	"github.com/aBITnav/cloudsql-edge/internal/schema"
)

// --- RLS Posture Audit & Schema Drift Endpoints ---

func (s *Server) handleRLSAudit(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	rep, err := schema.AuditRLSPosture(ctx, s.engine)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "RLS_AUDIT_ERROR", err.Error(), "", false, "")
		return
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "markdown") {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(rep.RenderMarkdown()))
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleSchemaDrift(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	rep, err := s.drift.Detect(ctx, s.engine)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "DRIFT_DETECT_ERROR", err.Error(), "", false, "")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleSchemaDriftBaseline(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	snap, err := s.drift.Snapshot(ctx, s.engine)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "DRIFT_SNAPSHOT_ERROR", err.Error(), "", false, "")
		return
	}
	s.drift.SetBaseline(snap)
	writeJSON(w, http.StatusCreated, snap)
}

// --- Behavioral Anomaly & Data-Exfiltration Tripwire Endpoints ---

func (s *Server) handleTripwireStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.tripwire.Status())
}

func (s *Server) handleTripwireUnblock(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req struct {
		Subject string `json:"subject"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil || strings.TrimSpace(req.Subject) == "" {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "subject is required", "", false, "")
		return
	}
	released := s.tripwire.Unblock(req.Subject)
	s.recordAudit(r, principal, "security", "tripwire_unblock", req.Subject, "tripwire", "ok", "", 0, 0, 0, 0, false, "")
	writeJSON(w, http.StatusOK, map[string]any{"subject": req.Subject, "unblocked": released})
}

// --- Zero-Trust Ephemeral JIT Break-Glass Token Endpoints ---

func (s *Server) handleJITTokenMint(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req auth.JITMintRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	tok, rec, err := s.auth.MintJITToken(principal.Subject, req)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "JIT_MINT_FAILED", err.Error(), "Check auth.jit config, ticket_id requirement, and max_ttl.", false, "")
		return
	}
	s.recordAudit(r, principal, "auth", "jit_mint", rec.TicketID+":"+rec.Subject, "jit", "ok", "", 0, 0, 0, 0, false, "")
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":  tok,
		"record": rec,
	})
}

func (s *Server) handleJITTokenList(w http.ResponseWriter, _ *http.Request) {
	recs := s.auth.ListJITTokens()
	writeJSON(w, http.StatusOK, map[string]any{"tokens": recs, "count": len(recs)})
}

func (s *Server) handleJITTokenRevoke(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	jti := r.PathValue("jti")
	revoked := s.auth.RevokeJITToken(jti)
	if !revoked {
		s.writeError(w, r, http.StatusNotFound, "JIT_NOT_FOUND", "JIT token ID not found", "", false, "")
		return
	}
	s.recordAudit(r, principal, "auth", "jit_revoke", jti, "jit", "ok", "", 0, 0, 0, 0, false, "")
	writeJSON(w, http.StatusOK, map[string]any{"jti": jti, "revoked": true})
}

// --- Cross-Engine Polyglot Enrichment Join Endpoint ---

func (s *Server) handlePolyglotJoin(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	tenant, _ := principal.ClaimValue("tenant_id")
	var req polyglot.JoinRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.effectiveTimeout(principal, 0))
	defer cancel()
	res, err := s.joiner.Execute(ctx, principal, req)
	if err != nil {
		status := http.StatusBadRequest
		code := "POLYGLOT_JOIN_ERROR"
		var pe *guardrails.PolicyError
		if errors.As(err, &pe) {
			status = http.StatusForbidden
			code = pe.Code
		}
		s.recordAudit(r, principal, "polyglot", "join", req.SQL, "polyglot", "blocked", code, 0, 0, 0, 0, false, "")
		s.writeError(w, r, status, code, err.Error(), "Polyglot enrichment joins accept read-only SELECT queries with KV and/or DocStore lookups.", false, "")
		return
	}
	s.finops.Record(finops.UsageEvent{
		Tenant:      tenant,
		Principal:   principal.Subject,
		WorkflowID:  r.Header.Get("X-CloudSQL-Workflow-Id"),
		DurationMS:  res.DurationMS,
		RowsScanned: int64(res.RowCount + res.KVLookups + res.DocLookups),
	})
	s.recordAudit(r, principal, "polyglot", "join", req.SQL, strings.Join(res.SourcesConsulted, "+"), "ok", "", res.DurationMS, res.RowCount, 0, res.RedactedFields, false, "")
	writeJSON(w, http.StatusOK, res)
}

// --- Adaptive Result Summarizer & Deterministic Chart Spec Endpoint ---

func (s *Server) handleResultSummarize(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rows       []map[string]any `json:"rows"`
		SampleSize int              `json:"sample_size,omitempty"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "", false, "")
		return
	}
	writeJSON(w, http.StatusOK, schema.SummarizeRows(req.Rows, req.SampleSize))
}

// Accessors for embeddable pkg/edge & pkg/adk
func (s *Server) Tripwire() *guardrails.Tripwire { return s.tripwire }
func (s *Server) DriftDetector() *schema.DriftDetector { return s.drift }
func (s *Server) PolyglotJoiner() *polyglot.Joiner { return s.joiner }
