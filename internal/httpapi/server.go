package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/mcp"
	"github.com/aBITnav/cloudsql-edge/internal/observability"
	"github.com/aBITnav/cloudsql-edge/internal/tx"
	"github.com/aBITnav/cloudsql-edge/internal/version"
	"github.com/aBITnav/cloudsql-edge/internal/ws"
	"github.com/google/uuid"
)

// Server wires together HTTP endpoints, auth, guardrails, DB engine, TX manager, WS tunnel, and MCP.
type Server struct {
	cfg     config.Config
	engine  db.Engine
	auth    *auth.Authenticator
	txMgr   *tx.Manager
	wsTun   *ws.Tunnel
	mcpSrv  *mcp.Server
	metrics *observability.Registry
	limiter *PrincipalRateLimiter
	logger  *slog.Logger
	mux     *http.ServeMux
}

// NewServer constructs a fully wired HTTP API gateway.
func NewServer(
	cfg config.Config,
	engine db.Engine,
	authenticator *auth.Authenticator,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	metrics := observability.NewRegistry()
	txMgr := tx.NewManager(cfg.Tx, engine)
	wsTun := ws.NewTunnel(cfg.WebSocket, engine, logger)
	mcpSrv := mcp.NewServer(cfg.MCP, cfg.Guardrails, engine, metrics)
	limiter := NewPrincipalRateLimiter(cfg.Guardrails.RateLimitRPS, cfg.Guardrails.RateLimitBurst)

	s := &Server{
		cfg:     cfg,
		engine:  engine,
		auth:    authenticator,
		txMgr:   txMgr,
		wsTun:   wsTun,
		mcpSrv:  mcpSrv,
		metrics: metrics,
		limiter: limiter,
		logger:  logger,
		mux:     http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// Close releases transaction resources cleanly during graceful shutdown.
func (s *Server) Close(ctx context.Context) {
	s.txMgr.Close(ctx)
}

// Handler returns the root http.Handler with recovery, CORS, security headers, tracing, and logging.
func (s *Server) Handler() http.Handler {
	return s.middlewareChain(s.mux)
}

func (s *Server) registerRoutes() {
	// Unauthenticated ops / discovery endpoints
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	if s.cfg.Server.EnableOpenAPI {
		s.mux.HandleFunc("GET /openapi.json", s.handleOpenAPI)
	}
	if s.cfg.Server.EnableLLMsTxt {
		s.mux.HandleFunc("GET /llms.txt", s.handleLLMsTxt)
	}

	// Authenticated Data API routes
	s.mux.Handle("POST /v1/query", s.requireAuth(auth.ScopeQueryRead, s.handleQuery))
	s.mux.Handle("POST /v1/batch", s.requireAuth(auth.ScopeQueryRead, s.handleBatch))

	s.mux.Handle("POST /v1/tx/begin", s.requireAuth(auth.ScopeTx, s.handleTxBegin))
	s.mux.Handle("POST /v1/tx/{id}/query", s.requireAuth(auth.ScopeTx, s.handleTxQuery))
	s.mux.Handle("POST /v1/tx/{id}/exec", s.requireAuth(auth.ScopeTx, s.handleTxQuery))
	s.mux.Handle("POST /v1/tx/{id}/commit", s.requireAuth(auth.ScopeTx, s.handleTxCommit))
	s.mux.Handle("POST /v1/tx/{id}/rollback", s.requireAuth(auth.ScopeTx, s.handleTxRollback))

	if s.cfg.Server.EnableSchemaAPI {
		s.mux.Handle("GET /v1/schema", s.requireAuth(auth.ScopeQueryRead, s.handleSchemaOverview))
		s.mux.Handle("GET /v1/schema/{table}", s.requireAuth(auth.ScopeQueryRead, s.handleSchemaDescribe))
	}

	// Authenticated WebSocket wire tunnel
	s.mux.Handle("GET /v1/ws", s.requireAuth(auth.ScopeWS, s.wsTun.ServeHTTP))

	// Native MCP endpoint (GET metadata is authenticated if MCP requires auth; POST requires mcp scope)
	s.mux.Handle("GET /mcp", s.requireAuth(auth.ScopeMCP, s.mcpSrv.ServeHTTP))
	s.mux.Handle("POST /mcp", s.requireAuth(auth.ScopeMCP, s.mcpSrv.ServeHTTP))
}

// --- Request & Response DTOs ---

type queryRequest struct {
	SQL       string `json:"sql"`
	Params    []any  `json:"params,omitempty"`
	RowFormat string `json:"row_format,omitempty"` // "object" (default) | "array"
	Mode      string `json:"mode,omitempty"`       // "auto" (default) | "read" | "write"
	MaxRows   int    `json:"max_rows,omitempty"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
}

type batchStatement struct {
	SQL     string `json:"sql"`
	Params  []any  `json:"params,omitempty"`
	MaxRows int    `json:"max_rows,omitempty"`
}

type batchRequest struct {
	Atomic     *bool            `json:"atomic,omitempty"` // default: true
	ReadOnly   bool             `json:"read_only,omitempty"`
	Isolation  string           `json:"isolation,omitempty"`
	RowFormat  string           `json:"row_format,omitempty"`
	TimeoutMS  int              `json:"timeout_ms,omitempty"`
	Statements []batchStatement `json:"statements"`
}

type txBeginRequest struct {
	ReadOnly  bool   `json:"read_only,omitempty"`
	Isolation string `json:"isolation,omitempty"`
}

type apiErrorBody struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Hint      string `json:"hint,omitempty"`
	Retryable bool   `json:"retryable"`
	SQLState  string `json:"sqlstate,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

type apiErrorEnvelope struct {
	Error apiErrorBody `json:"error"`
}

// --- Handlers ---

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"dialect": s.engine.Dialect(),
		"build":   version.Current(),
	})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.engine.Ping(ctx); err != nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "DB_UNAVAILABLE", "Cloud SQL readiness check failed", "Verify Cloud SQL instance connectivity, IAM permissions, and VPC egress.", true, db.ExtractSQLState(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ready",
		"dialect":          s.engine.Dialect(),
		"has_read_replica": s.engine.HasReadReplica(),
		"pool":             s.engine.Stats(),
		"active_txs":       s.txMgr.ActiveCount(),
		"active_ws":        s.wsTun.ActiveCount(),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	s.metrics.WritePrometheus(w, s.engine.Stats(), s.txMgr.ActiveCount(), s.wsTun.ActiveCount())
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, BuildOpenAPISpec(s.cfg, s.engine.Dialect()))
}

func (s *Server) handleLLMsTxt(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, BuildLLMsTxt(s.cfg, s.engine.Dialect()))
}

func (s *Server) handleQuery(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req queryRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Send a valid JSON object with a 'sql' string and optional 'params' array.", false, "")
		return
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "read" && mode != "write" {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_MODE", fmt.Sprintf("invalid mode %q", req.Mode), "Use mode 'auto', 'read', or 'write'.", false, "")
		return
	}

	isReadOnly := s.cfg.Guardrails.ReadOnlyGlobal || principal.ReadOnly || mode == "read"
	analysis, pErr := guardrails.Validate(req.SQL, guardrails.Options{
		ReadOnly:            isReadOnly,
		AllowMultiStatement: s.cfg.Guardrails.AllowMultiStatement,
		AllowTxControl:      false,
		BlockDDL:            s.cfg.Guardrails.BlockDDL,
		RequireExplainSafe:  isReadOnly,
	})
	if pErr != nil {
		status := http.StatusBadRequest
		if pErr.Code == "READ_ONLY_VIOLATION" || pErr.Code == "DDL_BLOCKED" {
			status = http.StatusForbidden
		}
		s.writeError(w, r, status, pErr.Code, pErr.Message, pErr.Hint, false, "")
		return
	}

	// Enforce write scope when executing mutating SQL.
	if analysis.Kind != guardrails.KindRead && analysis.Kind != guardrails.KindExplain {
		if !principal.HasScope(auth.ScopeQueryWrite) {
			s.writeError(w, r, http.StatusForbidden, "INSUFFICIENT_SCOPE", "mutating SQL requires 'query:write' scope", "Mint a token with scopes=['query:read','query:write'] or switch to a read-only SELECT query.", false, "")
			return
		}
	}

	target := db.TargetPrimary
	if s.engine.HasReadReplica() {
		if mode == "read" || (mode == "auto" && s.cfg.Database.AutoReadSplit && analysis.CanRouteToReplica()) {
			target = db.TargetReplica
		}
	}

	rowFormat, err := parseRowFormat(req.RowFormat)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_ROW_FORMAT", err.Error(), "Use row_format 'object' or 'array'.", false, "")
		return
	}

	timeout := s.effectiveTimeout(principal, req.TimeoutMS)
	qCtx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	res, err := s.engine.Query(qCtx, req.SQL, req.Params, db.QueryOptions{
		MaxRows:    s.effectiveMaxRows(principal, req.MaxRows),
		RowFormat:  rowFormat,
		Target:     target,
		ReadOnlyTx: isReadOnly && analysis.Kind == guardrails.KindRead,
	})
	if err != nil {
		s.metrics.ObserveQuery(target, false, 0)
		s.writeDBError(w, r, err)
		return
	}
	s.metrics.ObserveQuery(res.Target, true, res.RowCount)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBatch(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req batchRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Send JSON with a non-empty 'statements' array.", false, "")
		return
	}
	if len(req.Statements) == 0 {
		s.writeError(w, r, http.StatusBadRequest, "EMPTY_BATCH", "statements must contain at least one query", "Provide one or more { sql, params } objects in 'statements'.", false, "")
		return
	}
	if len(req.Statements) > s.cfg.Guardrails.MaxBatchStatements {
		s.writeError(w, r, http.StatusBadRequest, "BATCH_TOO_LARGE",
			fmt.Sprintf("batch size %d exceeds maximum %d", len(req.Statements), s.cfg.Guardrails.MaxBatchStatements),
			"Split the batch into smaller chunks or increase guardrails.max_batch_statements.", false, "")
		return
	}

	atomicMode := true
	if req.Atomic != nil {
		atomicMode = *req.Atomic
	}
	rowFormat, err := parseRowFormat(req.RowFormat)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_ROW_FORMAT", err.Error(), "Use row_format 'object' or 'array'.", false, "")
		return
	}

	isReadOnly := s.cfg.Guardrails.ReadOnlyGlobal || principal.ReadOnly || req.ReadOnly
	allReplicaSafe := true

	// Pre-validate every statement before opening a transaction.
	for i, st := range req.Statements {
		analysis, pErr := guardrails.Validate(st.SQL, guardrails.Options{
			ReadOnly:            isReadOnly,
			AllowMultiStatement: s.cfg.Guardrails.AllowMultiStatement,
			AllowTxControl:      false,
			BlockDDL:            s.cfg.Guardrails.BlockDDL,
			RequireExplainSafe:  isReadOnly,
		})
		if pErr != nil {
			status := http.StatusBadRequest
			if pErr.Code == "READ_ONLY_VIOLATION" || pErr.Code == "DDL_BLOCKED" {
				status = http.StatusForbidden
			}
			s.writeError(w, r, status, pErr.Code, fmt.Sprintf("statement[%d]: %s", i, pErr.Message), pErr.Hint, false, "")
			return
		}
		if analysis.Kind != guardrails.KindRead && analysis.Kind != guardrails.KindExplain {
			allReplicaSafe = false
			if !principal.HasScope(auth.ScopeQueryWrite) {
				s.writeError(w, r, http.StatusForbidden, "INSUFFICIENT_SCOPE",
					fmt.Sprintf("statement[%d] requires 'query:write' scope", i),
					"Authenticate with a write-enabled token.", false, "")
				return
			}
		}
	}

	timeout := s.effectiveTimeout(principal, req.TimeoutMS)
	qCtx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	results := make([]*db.QueryResult, 0, len(req.Statements))

	if atomicMode {
		dbTx, err := s.engine.BeginTx(qCtx, db.TxOptions{
			Isolation: req.Isolation,
			ReadOnly:  isReadOnly || allReplicaSafe,
		})
		if err != nil {
			s.writeDBError(w, r, err)
			return
		}
		rolledBack := false
		defer func() {
			if !rolledBack {
				_ = dbTx.Rollback(context.Background())
			}
		}()

		for _, st := range req.Statements {
			res, err := dbTx.Query(qCtx, st.SQL, st.Params, db.QueryOptions{
				MaxRows:   s.effectiveMaxRows(principal, st.MaxRows),
				RowFormat: rowFormat,
			})
			if err != nil {
				s.metrics.ObserveQuery(db.TargetPrimary, false, 0)
				_ = dbTx.Rollback(context.Background())
				rolledBack = true
				s.writeDBError(w, r, err)
				return
			}
			s.metrics.ObserveQuery(res.Target, true, res.RowCount)
			results = append(results, res)
		}
		if err := dbTx.Commit(qCtx); err != nil {
			s.writeDBError(w, r, err)
			return
		}
		rolledBack = true
	} else {
		for _, st := range req.Statements {
			target := db.TargetPrimary
			if allReplicaSafe && s.engine.HasReadReplica() && s.cfg.Database.AutoReadSplit {
				target = db.TargetReplica
			}
			res, err := s.engine.Query(qCtx, st.SQL, st.Params, db.QueryOptions{
				MaxRows:    s.effectiveMaxRows(principal, st.MaxRows),
				RowFormat:  rowFormat,
				Target:     target,
				ReadOnlyTx: isReadOnly,
			})
			if err != nil {
				s.metrics.ObserveQuery(target, false, 0)
				s.writeDBError(w, r, err)
				return
			}
			s.metrics.ObserveQuery(res.Target, true, res.RowCount)
			results = append(results, res)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"atomic":  atomicMode,
		"results": results,
	})
}

func (s *Server) handleTxBegin(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req txBeginRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := s.decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Provide optional { read_only, isolation } JSON body.", false, "")
			return
		}
	}

	readOnly := req.ReadOnly || s.cfg.Guardrails.ReadOnlyGlobal || principal.ReadOnly
	if !readOnly && !principal.HasScope(auth.ScopeQueryWrite) {
		readOnly = true
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()

	sess, err := s.txMgr.Begin(ctx, principal.Subject, db.TxOptions{
		Isolation: req.Isolation,
		ReadOnly:  readOnly,
	})
	if err != nil {
		switch {
		case errors.Is(err, tx.ErrTxDisabled):
			s.writeError(w, r, http.StatusNotFound, "TX_DISABLED", err.Error(), "Enable transactions.enabled in gateway config.", false, "")
		case errors.Is(err, tx.ErrTxCapacity):
			s.writeError(w, r, http.StatusServiceUnavailable, "TX_CAPACITY_REACHED", err.Error(), "Retry shortly or commit/rollback idle transactions promptly.", true, "")
		default:
			s.writeDBError(w, r, err)
		}
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"tx_id":      sess.ID,
		"read_only":  sess.ReadOnly,
		"isolation":  sess.Isolation,
		"expires_at": sess.ExpiresAt.Format(time.RFC3339),
	})
}

func (s *Server) handleTxQuery(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	txID := r.PathValue("id")
	txReadOnly, err := s.txMgr.IsReadOnly(txID, principal.Subject)
	if err != nil {
		s.writeTxError(w, r, err)
		return
	}

	var req queryRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Send JSON with 'sql' and optional 'params'.", false, "")
		return
	}

	isReadOnly := txReadOnly || s.cfg.Guardrails.ReadOnlyGlobal || principal.ReadOnly
	analysis, pErr := guardrails.Validate(req.SQL, guardrails.Options{
		ReadOnly:            isReadOnly,
		AllowMultiStatement: s.cfg.Guardrails.AllowMultiStatement,
		AllowTxControl:      false,
		BlockDDL:            s.cfg.Guardrails.BlockDDL,
		RequireExplainSafe:  isReadOnly,
	})
	if pErr != nil {
		status := http.StatusBadRequest
		if pErr.Code == "READ_ONLY_VIOLATION" || pErr.Code == "DDL_BLOCKED" {
			status = http.StatusForbidden
		}
		s.writeError(w, r, status, pErr.Code, pErr.Message, pErr.Hint, false, "")
		return
	}
	if analysis.Kind != guardrails.KindRead && analysis.Kind != guardrails.KindExplain && !principal.HasScope(auth.ScopeQueryWrite) {
		s.writeError(w, r, http.StatusForbidden, "INSUFFICIENT_SCOPE", "mutating SQL inside transaction requires 'query:write' scope", "", false, "")
		return
	}

	rowFormat, err := parseRowFormat(req.RowFormat)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_ROW_FORMAT", err.Error(), "Use 'object' or 'array'.", false, "")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.effectiveTimeout(principal, req.TimeoutMS))
	defer cancel()

	res, err := s.txMgr.Query(ctx, txID, principal.Subject, req.SQL, req.Params, db.QueryOptions{
		MaxRows:   s.effectiveMaxRows(principal, req.MaxRows),
		RowFormat: rowFormat,
	})
	if err != nil {
		if errors.Is(err, tx.ErrTxNotFound) || errors.Is(err, tx.ErrTxForbidden) {
			s.writeTxError(w, r, err)
			return
		}
		s.writeDBError(w, r, err)
		return
	}
	s.metrics.ObserveQuery(res.Target, true, res.RowCount)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTxCommit(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	txID := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	if err := s.txMgr.Commit(ctx, txID, principal.Subject); err != nil {
		if errors.Is(err, tx.ErrTxNotFound) || errors.Is(err, tx.ErrTxForbidden) {
			s.writeTxError(w, r, err)
			return
		}
		s.writeDBError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tx_id": txID, "status": "committed"})
}

func (s *Server) handleTxRollback(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	txID := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	if err := s.txMgr.Rollback(ctx, txID, principal.Subject); err != nil {
		if errors.Is(err, tx.ErrTxNotFound) || errors.Is(err, tx.ErrTxForbidden) {
			s.writeTxError(w, r, err)
			return
		}
		s.writeDBError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tx_id": txID, "status": "rolled_back"})
}

func (s *Server) handleSchemaOverview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	tables, err := s.engine.SchemaOverview(ctx)
	if err != nil {
		s.writeDBError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"dialect": s.engine.Dialect(),
		"tables":  tables,
	})
}

func (s *Server) handleSchemaDescribe(w http.ResponseWriter, r *http.Request) {
	table := r.PathValue("table")
	schema := r.URL.Query().Get("schema")
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	cols, err := s.engine.DescribeTable(ctx, schema, table)
	if err != nil {
		s.writeError(w, r, http.StatusNotFound, "TABLE_NOT_FOUND", err.Error(), "Call GET /v1/schema to list available tables.", false, "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schema":  schema,
		"table":   table,
		"columns": cols,
	})
}

// --- Middleware ---

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// Unwrap supports http.ResponseController.
func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

// Hijack delegates connection hijacking so WebSocket upgrades work through middleware.
func (sr *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := sr.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support hijacking")
	}
	return hj.Hijack()
}

// Flush delegates streaming flushes for SSE / chunked responses.
func (sr *statusRecorder) Flush() {
	if fl, ok := sr.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (s *Server) middlewareChain(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := r.Header.Get("X-Request-Id")
		if reqID == "" {
			reqID = uuid.NewString()
		}
		w.Header().Set("X-Request-Id", reqID)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if tp := r.Header.Get("traceparent"); tp != "" {
			w.Header().Set("traceparent", tp)
		}

		// Strict CORS handling
		if origin := r.Header.Get("Origin"); origin != "" && s.isOriginAllowed(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-CloudSQL-Edge-Token, X-Request-Id, traceparent")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Max-Age", "3600")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		ctx := context.WithValue(r.Context(), reqIDKey{}, reqID)
		r = r.WithContext(ctx)

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if pv := recover(); pv != nil {
				s.logger.Error("panic recovered in HTTP handler", "request_id", reqID, "panic", fmt.Sprint(pv))
				s.writeError(rec, r, http.StatusInternalServerError, "INTERNAL_ERROR", "unexpected server error", "Retry or inspect gateway logs with request_id.", true, "")
			}
			route := r.Pattern
			if route == "" {
				route = r.URL.Path
			}
			dur := time.Since(start)
			s.metrics.ObserveHTTP(route, rec.status, dur)
			s.logger.Info("http_request",
				"request_id", reqID,
				"method", r.Method,
				"path", r.URL.Path,
				"status", rec.status,
				"duration_ms", float64(dur.Microseconds())/1000.0,
			)
		}()

		next.ServeHTTP(rec, r)
	})
}

func (s *Server) requireAuth(requiredScope string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, err := s.auth.AuthenticateRequest(r.Context(), r)
		if err != nil {
			code := "UNAUTHORIZED"
			hint := "Pass Authorization: Bearer <token> or X-CloudSQL-Edge-Token: <token>."
			if errors.Is(err, auth.ErrExpiredToken) {
				code = "TOKEN_EXPIRED"
				hint = "Mint a fresh token with `cloudsql-edge token mint` or refresh your Google OIDC identity token."
			} else if errors.Is(err, auth.ErrUntrustedPrincipal) {
				code = "UNTRUSTED_PRINCIPAL"
				hint = "Add the principal's service account email or domain to auth.oidc.allowed_emails/allowed_domains."
			}
			s.writeError(w, r, http.StatusUnauthorized, code, err.Error(), hint, false, "")
			return
		}

		if requiredScope != "" && !principal.HasScope(requiredScope) {
			s.writeError(w, r, http.StatusForbidden, "INSUFFICIENT_SCOPE",
				fmt.Sprintf("principal %q lacks required scope %q", principal.Subject, requiredScope),
				fmt.Sprintf("Grant scope %q to this token or API key.", requiredScope), false, "")
			return
		}

		if !s.limiter.Allow(principal.Subject, principal.RateLimitRPS) {
			w.Header().Set("Retry-After", "1")
			s.writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "request rate limit exceeded", "Back off exponentially and retry after 1 second.", true, "")
			return
		}

		next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), principal)))
	})
}

// --- Helpers ---

type reqIDKey struct{}

func requestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(reqIDKey{}).(string)
	return id
}

func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	maxBytes := s.cfg.Server.MaxBodyBytes
	if maxBytes <= 0 {
		maxBytes = 4 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func (s *Server) effectiveMaxRows(principal auth.Principal, requested int) int {
	limit := s.cfg.Guardrails.DefaultMaxRows
	if requested > 0 {
		limit = requested
	}
	if principal.MaxRows > 0 && principal.MaxRows < limit {
		limit = principal.MaxRows
	}
	if s.cfg.Guardrails.HardMaxRows > 0 && limit > s.cfg.Guardrails.HardMaxRows {
		limit = s.cfg.Guardrails.HardMaxRows
	}
	return limit
}

func (s *Server) effectiveTimeout(principal auth.Principal, requestedMS int) time.Duration {
	d := s.cfg.Guardrails.DefaultQueryTimeout
	if requestedMS > 0 {
		d = time.Duration(requestedMS) * time.Millisecond
	}
	if principal.TimeoutMS > 0 {
		pt := time.Duration(principal.TimeoutMS) * time.Millisecond
		if pt < d {
			d = pt
		}
	}
	if s.cfg.Guardrails.MaxQueryTimeout > 0 && d > s.cfg.Guardrails.MaxQueryTimeout {
		d = s.cfg.Guardrails.MaxQueryTimeout
	}
	if d < 100*time.Millisecond {
		d = 100 * time.Millisecond
	}
	return d
}

func (s *Server) isOriginAllowed(origin string) bool {
	if len(s.cfg.Server.AllowedOrigins) == 0 {
		return false
	}
	if slices.Contains(s.cfg.Server.AllowedOrigins, "*") {
		return true
	}
	return slices.Contains(s.cfg.Server.AllowedOrigins, origin)
}

func parseRowFormat(raw string) (db.RowFormat, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "object":
		return db.RowFormatObject, nil
	case "array":
		return db.RowFormatArray, nil
	default:
		return "", fmt.Errorf("invalid row_format %q", raw)
	}
}

func (s *Server) writeTxError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, tx.ErrTxNotFound):
		s.writeError(w, r, http.StatusNotFound, "TX_NOT_FOUND", err.Error(), "Transaction may have timed out or already completed. Start a new transaction with POST /v1/tx/begin.", false, "")
	case errors.Is(err, tx.ErrTxForbidden):
		s.writeError(w, r, http.StatusForbidden, "TX_FORBIDDEN", err.Error(), "Transactions are strictly bound to the authenticated principal that created them.", false, "")
	default:
		s.writeDBError(w, r, err)
	}
}

func (s *Server) writeDBError(w http.ResponseWriter, r *http.Request, err error) {
	sqlState := db.ExtractSQLState(err)
	retryable := db.IsTransientError(err)
	status := http.StatusBadRequest
	code := "QUERY_FAILED"
	hint := "Check SQL syntax, parameter placeholders ($1 for Postgres, ? for MySQL), and table/column names via GET /v1/schema."

	if errors.Is(err, context.DeadlineExceeded) {
		status = http.StatusGatewayTimeout
		code = "QUERY_TIMEOUT"
		hint = "Optimize the query (inspect with EXPLAIN), add a LIMIT clause, or raise timeout_ms within gateway limits."
		retryable = true
	} else if retryable {
		status = http.StatusServiceUnavailable
		code = "DB_TRANSIENT_ERROR"
		hint = "Transient database/serialization error; retry with exponential backoff."
	}

	s.writeError(w, r, status, code, err.Error(), hint, retryable, sqlState)
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, status int, code, msg, hint string, retryable bool, sqlState string) {
	writeJSON(w, status, apiErrorEnvelope{
		Error: apiErrorBody{
			Code:      code,
			Message:   msg,
			Hint:      hint,
			Retryable: retryable,
			SQLState:  sqlState,
			RequestID: requestIDFromContext(r.Context()),
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
