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
	"strconv"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/a2a"
	"github.com/aBITnav/cloudsql-edge/internal/approvals"
	"github.com/aBITnav/cloudsql-edge/internal/audit"
	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/cache"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/docstore"
	"github.com/aBITnav/cloudsql-edge/internal/finops"
	"github.com/aBITnav/cloudsql-edge/internal/gcp"
	"github.com/aBITnav/cloudsql-edge/internal/graphql"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/kv"
	"github.com/aBITnav/cloudsql-edge/internal/mcp"
	"github.com/aBITnav/cloudsql-edge/internal/memory"
	"github.com/aBITnav/cloudsql-edge/internal/metricslayer"
	"github.com/aBITnav/cloudsql-edge/internal/migrate"
	"github.com/aBITnav/cloudsql-edge/internal/observability"
	"github.com/aBITnav/cloudsql-edge/internal/olap"
	"github.com/aBITnav/cloudsql-edge/internal/polyglot"
	"github.com/aBITnav/cloudsql-edge/internal/realtime"
	"github.com/aBITnav/cloudsql-edge/internal/sandbox"
	"github.com/aBITnav/cloudsql-edge/internal/schema"
	"github.com/aBITnav/cloudsql-edge/internal/sharedstate"
	"github.com/aBITnav/cloudsql-edge/internal/studio"
	"github.com/aBITnav/cloudsql-edge/internal/tx"
	"github.com/aBITnav/cloudsql-edge/internal/vector"
	"github.com/aBITnav/cloudsql-edge/internal/version"
	"github.com/aBITnav/cloudsql-edge/internal/ws"
	"github.com/google/uuid"
)

// Server wires together HTTP endpoints, auth, guardrails, RLS, SWR cache, approvals,
// semantic schema index, pgvector RAG, advisors, DB engine, TX manager, WS tunnel, and MCP.
type Server struct {
	cfg          config.Config
	engine       db.Engine
	router       *db.Router
	auth         *auth.Authenticator
	txMgr        *tx.Manager
	wsTun        *ws.Tunnel
	mcpSrv       *mcp.Server
	schemaIdx    *schema.Index
	redactor     *guardrails.Redactor
	quota        *guardrails.QuotaTracker
	planMonitor  *guardrails.PlanMonitor
	bulkhead     *BulkheadLimiter
	approvals    *approvals.Store
	swrCache     *cache.SWRCache
	semCache     *cache.SemanticCache
	auditLog     *audit.Logger
	embedder     vector.Embedder
	metricsCat   *metricslayer.Catalog
	sandboxMgr   *sandbox.Manager
	realtime     *realtime.Broker
	cdcBridge    *realtime.CDCBridge
	gqlEngine    *graphql.Engine
	a2aSrv       *a2a.Server
	memStore     *memory.Store
	tasksDisp    *gcp.CloudTasksDispatcher
	migrator     *migrate.Runner
	bqFed        *gcp.BigQueryFederatedClient
	finops       *finops.Tracker
	kvEngine     *kv.Engine
	docEngine    *docstore.Engine
	olapEngine   *olap.Engine
	drift        *schema.DriftDetector
	tripwire     *guardrails.Tripwire
	joiner       *polyglot.Joiner
	restEntities map[string]config.RESTEntityConfig
	vecCols      map[string]config.VectorCollectionConfig
	metrics      *observability.Registry
	limiter      *PrincipalRateLimiter
	logger       *slog.Logger
	mux          *http.ServeMux
}

// NewServer constructs a fully wired HTTP API gateway (single default Engine).
func NewServer(
	cfg config.Config,
	engine db.Engine,
	authenticator *auth.Authenticator,
	logger *slog.Logger,
) *Server {
	router := db.NewRouter(engine, cfg.Database.MaxReplicaLagMS, cfg.Database.RYOWWindow)
	return NewServerWithRouter(cfg, router, authenticator, logger)
}

// NewServerWithRouter constructs a fully wired HTTP API gateway backed by a multi-DB Router.
func NewServerWithRouter(
	cfg config.Config,
	router *db.Router,
	authenticator *auth.Authenticator,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	engine, _ := router.Resolve("default")
	metrics := observability.NewRegistry()
	txMgr := tx.NewManager(cfg.Tx, engine)
	wsTun := ws.NewTunnel(cfg.WebSocket, engine, logger)
	schemaIdx := schema.NewIndex(engine, 2*time.Minute)
	redactor := guardrails.NewRedactor(cfg.Guardrails.PII)
	if dlp := gcp.NewCloudDLPDeidentifier(cfg.Guardrails.PII.DLP, nil); dlp != nil {
		redactor.SetDeidentifier(dlp)
	}
	quota := guardrails.NewQuotaTracker(cfg.Guardrails.Quota)
	planMonitor := guardrails.NewPlanMonitor(cfg.Guardrails.PlanMonitor)
	bulkhead := NewBulkheadLimiter(cfg.Guardrails.Bulkhead)
	approvalSecret := cfg.Approvals.SigningSecret
	if approvalSecret == "" && len(cfg.Auth.SigningKeys) > 0 {
		approvalSecret = cfg.Auth.SigningKeys[0].Secret
	}
	approvalStore := approvals.NewStore(cfg.Approvals, engine, approvalSecret)
	swrCache := cache.NewSWRCache(cfg.Cache)
	semCache := cache.NewSemanticCache(cfg.Cache.Semantic)
	auditLogger := audit.NewLogger(cfg.Audit.MaxEvents, cfg.Audit.SinkPath)
	if cfg.Audit.WebhookURL != "" {
		auditLogger.SetWebhookURL(cfg.Audit.WebhookURL)
	}
	if cfg.Audit.BigQueryTable != "" {
		bqSink := audit.NewBatchedBigQuerySink(cfg.Audit.BigQueryTable, cfg.Audit.BatchSize, cfg.Audit.FlushInterval, "", nil)
		auditLogger.SetBigQuerySink(bqSink)
	}
	embedder := vector.NewEmbedder(cfg.Vector.Embedder)
	metricsCat := metricslayer.NewCatalog(cfg.MetricsLayer)
	sandboxMgr := sandbox.NewManager(cfg.Sandbox, nil)
	rtBroker := realtime.NewBroker(cfg.Realtime)
	cdcBridge := realtime.NewCDCBridge(cfg.Realtime, rtBroker, nil)
	gqlEngine := graphql.NewEngine(cfg.GraphQL, cfg.REST, redactor)
	a2aSrv := a2a.NewServer(cfg, engine, schemaIdx, metricsCat, embedder, redactor)
	memStore := memory.NewStore(cfg.Memory, embedder)
	tasksDisp := gcp.NewCloudTasksDispatcher(cfg.CloudTasks, "", nil)
	migrator := migrate.NewRunner(cfg.Migrations, nil)
	bqFed := gcp.NewBigQueryFederatedClient(cfg.BigQuery, "", nil)
	finopsTracker := finops.NewTracker(cfg.FinOps)
	kvEng := kv.NewEngine(cfg.KV, redactor)
	docEng := docstore.NewEngine(cfg.DocStore, redactor, nil)
	olapEng := olap.NewEngine(cfg.OLAP, nil)
	driftDet := schema.NewDriftDetector()
	tripwire := guardrails.NewTripwire(cfg.Guardrails.Tripwire)
	if ss, err := sharedstate.New(cfg.SharedState); err != nil {
		logger.Warn("shared_state initialization failed", "error", err)
	} else if ss != nil {
		if authenticator != nil {
			authenticator.SetSharedStore(ss)
		}
		tripwire.SetSharedStore(ss)
	}
	joiner := polyglot.NewJoiner(cfg, engine, kvEng, docEng, redactor)
	a2aSrv.SetV4Engines(kvEng, docEng, olapEng)
	mcpSrv := mcp.NewServer(cfg, engine, schemaIdx, redactor, approvalStore, auditLogger, metrics, embedder, metricsCat, sandboxMgr)
	mcpSrv.SetPlanMonitor(planMonitor)
	mcpSrv.SetV3Services(memStore, bqFed, finopsTracker)
	mcpSrv.SetV4Engines(kvEng, docEng, olapEng)
	mcpSrv.SetV41Services(joiner, driftDet)
	limiter := NewPrincipalRateLimiter(cfg.Guardrails.RateLimitRPS, cfg.Guardrails.RateLimitBurst)

	vecCols := make(map[string]config.VectorCollectionConfig, len(cfg.Vector.Collections))
	for _, vc := range cfg.Vector.Collections {
		vecCols[vc.Name] = vc
	}
	restEntities := make(map[string]config.RESTEntityConfig, len(cfg.REST.Entities))
	for _, re := range cfg.REST.Entities {
		restEntities[re.Name] = re
	}

	s := &Server{
		cfg:          cfg,
		engine:       engine,
		router:       router,
		auth:         authenticator,
		txMgr:        txMgr,
		wsTun:        wsTun,
		mcpSrv:       mcpSrv,
		schemaIdx:    schemaIdx,
		redactor:     redactor,
		quota:        quota,
		planMonitor:  planMonitor,
		bulkhead:     bulkhead,
		approvals:    approvalStore,
		swrCache:     swrCache,
		semCache:     semCache,
		auditLog:     auditLogger,
		embedder:     embedder,
		metricsCat:   metricsCat,
		sandboxMgr:   sandboxMgr,
		realtime:     rtBroker,
		cdcBridge:    cdcBridge,
		gqlEngine:    gqlEngine,
		a2aSrv:       a2aSrv,
		memStore:     memStore,
		tasksDisp:    tasksDisp,
		migrator:     migrator,
		bqFed:        bqFed,
		finops:       finopsTracker,
		kvEngine:     kvEng,
		docEngine:    docEng,
		olapEngine:   olapEng,
		drift:        driftDet,
		tripwire:     tripwire,
		joiner:       joiner,
		restEntities: restEntities,
		vecCols:      vecCols,
		metrics:      metrics,
		limiter:      limiter,
		logger:       logger,
		mux:          http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// RegisterDatabase registers an additional named DB engine on the multi-DB router (useful for tests/plugins).
func (s *Server) RegisterDatabase(name string, eng db.Engine) {
	s.router.Register(name, eng)
}

// Close releases transaction, sandbox, CDC bridge, and audit sink resources cleanly during graceful shutdown.
func (s *Server) Close(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.txMgr.Close(ctx)
	s.sandboxMgr.Close()
	if s.cdcBridge != nil {
		s.cdcBridge.Stop()
	}
	if s.auditLog != nil {
		_ = s.auditLog.Close(ctx)
	}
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
	s.mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.handleOAuthProtectedResource)
	s.mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.handleOAuthProtectedResource)
	if s.cfg.A2A.Enabled {
		s.mux.HandleFunc("GET /.well-known/agent.json", s.handleAgentCard)
	}
	if s.cfg.Server.EnableOpenAPI {
		s.mux.HandleFunc("GET /openapi.json", s.handleOpenAPI)
	}
	if s.cfg.Server.EnableLLMsTxt {
		s.mux.HandleFunc("GET /llms.txt", s.handleLLMsTxt)
	}
	if s.cfg.Server.EnableStudio && s.cfg.Environment != "production" {
		s.mux.HandleFunc("GET /studio", studio.ServeHTTP)
	}

	// Authenticated Data API routes
	s.mux.Handle("POST /v1/query", s.requireAuth(auth.ScopeQueryRead, s.handleQuery))
	s.mux.Handle("POST /v1/query/stream", s.requireAuth(auth.ScopeQueryRead, s.handleQueryStream))
	s.mux.Handle("POST /v1/sql/lint", s.requireAuth(auth.ScopeQueryRead, s.handleSQLLint))
	s.mux.Handle("POST /v1/batch", s.requireAuth(auth.ScopeQueryRead, s.handleBatch))
	s.mux.Handle("GET /v1/capabilities", s.requireAuth(auth.ScopeQueryRead, s.handleCapabilities))
	s.mux.Handle("GET /v1/audit", s.requireAuth(auth.ScopeQueryRead, s.handleAuditLog))
	s.mux.Handle("GET /v1/stats/queries", s.requireAuth(auth.ScopeQueryRead, s.handleQueryStats))

	s.mux.Handle("POST /v1/tx/begin", s.requireAuth(auth.ScopeTx, s.handleTxBegin))
	s.mux.Handle("POST /v1/tx/{id}/query", s.requireAuth(auth.ScopeTx, s.handleTxQuery))
	s.mux.Handle("POST /v1/tx/{id}/exec", s.requireAuth(auth.ScopeTx, s.handleTxQuery))
	s.mux.Handle("POST /v1/tx/{id}/commit", s.requireAuth(auth.ScopeTx, s.handleTxCommit))
	s.mux.Handle("POST /v1/tx/{id}/rollback", s.requireAuth(auth.ScopeTx, s.handleTxRollback))

	if s.cfg.Server.EnableSchemaAPI {
		s.mux.Handle("GET /v1/schema", s.requireAuth(auth.ScopeQueryRead, s.handleSchemaOverview))
		s.mux.Handle("GET /v1/schema/search", s.requireAuth(auth.ScopeQueryRead, s.handleSchemaSearch))
		s.mux.Handle("GET /v1/schema/{table}", s.requireAuth(auth.ScopeQueryRead, s.handleSchemaDescribe))
	}

	// F6: RLS-scoped pgvector hybrid search
	if s.cfg.Vector.Enabled {
		s.mux.Handle("POST /v1/vector/search", s.requireAuth(auth.ScopeQueryRead, s.handleVectorSearch))
	}

	// F7: Live DB slow queries & health advisors
	s.mux.Handle("GET /v1/advisors", s.requireAuth(auth.ScopeQueryRead, s.handleAdvisors))

	// F8: Regional SWR Cache tag invalidation
	s.mux.Handle("POST /v1/cache/invalidate", s.requireAuth(auth.ScopeQueryWrite, s.handleCacheInvalidate))

	// F2: 2-Phase Human-in-the-Loop Approvals API + 1-Click Revert + ChatOps / Elicitation Cards
	if s.cfg.Approvals.Enabled {
		s.mux.Handle("GET /v1/approvals", s.requireAuth(auth.ScopeApprove, s.handleApprovalsList))
		s.mux.Handle("GET /v1/approvals/{id}/card", s.requireAuth(auth.ScopeApprove, s.handleApprovalCard))
		s.mux.Handle("POST /v1/approvals/callback", s.requireAuth(auth.ScopeApprove, s.handleApprovalCallback))
		s.mux.Handle("POST /v1/approvals/{id}/approve", s.requireAuth(auth.ScopeApprove, s.handleApprovalApprove))
		s.mux.Handle("POST /v1/approvals/{id}/reject", s.requireAuth(auth.ScopeApprove, s.handleApprovalReject))
		s.mux.Handle("POST /v1/approvals/{id}/revert", s.requireAuth(auth.ScopeApprove, s.handleApprovalRevert))
	}

	// EXPLAIN Plan Regression Monitor
	s.mux.Handle("GET /v1/plans/regressions", s.requireAuth(auth.ScopeQueryRead, s.handlePlanRegressions))

	// Auto-Generated GraphQL Endpoint
	if s.cfg.GraphQL.Enabled {
		s.mux.Handle("POST /v1/graphql", s.requireAuth(auth.ScopeQueryRead, s.handleGraphQL))
	}

	// Ephemeral Cloud SQL PITR Sandboxes + Sandbox Anonymizer
	s.mux.Handle("GET /v1/sandboxes", s.requireAuth(auth.ScopeQueryRead, s.handleSandboxesList))
	s.mux.Handle("POST /v1/sandboxes", s.requireAuth(auth.ScopeQueryWrite, s.handleSandboxCreate))
	s.mux.Handle("POST /v1/sandboxes/{id}/anonymize", s.requireAuth(auth.ScopeQueryWrite, s.handleSandboxAnonymize))
	s.mux.Handle("DELETE /v1/sandboxes/{id}", s.requireAuth(auth.ScopeQueryWrite, s.handleSandboxDelete))

	// Google A2A Protocol Specialist Agent
	if s.cfg.A2A.Enabled {
		s.mux.Handle("POST /a2a", s.requireAuth(auth.ScopeMCP, s.a2aSrv.ServeHTTP))
	}

	// Managed Agent Memory Bank & ADK Sessions
	if s.cfg.Memory.Enabled {
		s.mux.Handle("POST /v1/memory", s.requireAuth(auth.ScopeQueryWrite, s.handleMemoryPut))
		s.mux.Handle("POST /v1/memory/search", s.requireAuth(auth.ScopeQueryRead, s.handleMemorySearch))
		s.mux.Handle("DELETE /v1/memory/{id}", s.requireAuth(auth.ScopeQueryWrite, s.handleMemoryForget))
		s.mux.Handle("POST /v1/sessions", s.requireAuth(auth.ScopeQueryWrite, s.handleSessionCreate))
		s.mux.Handle("GET /v1/sessions/{id}", s.requireAuth(auth.ScopeQueryRead, s.handleSessionGet))
		s.mux.Handle("POST /v1/sessions/{id}/events", s.requireAuth(auth.ScopeQueryWrite, s.handleSessionAppendEvent))
		s.mux.Handle("DELETE /v1/sessions/{id}", s.requireAuth(auth.ScopeQueryWrite, s.handleSessionDelete))
	}

	// CloudEvents v1.0 / Eventarc & Cloud Tasks Async Dispatcher
	s.mux.Handle("POST /v1/cloudevents", s.requireAuth(auth.ScopeQueryWrite, s.handleCloudEvents))
	if s.cfg.CloudTasks.Enabled {
		s.mux.Handle("POST /v1/jobs/dispatch", s.requireAuth(auth.ScopeQueryWrite, s.handleDispatchJob))
	}

	// Backup-Verified Online Migrations, Federated BigQuery, FinOps, Index Advisor & Admin Hot-Reload
	if s.cfg.Migrations.Enabled {
		s.mux.Handle("POST /v1/migrations/run", s.requireAuth(auth.ScopeAdmin, s.handleMigrationsRun))
	}
	if s.cfg.BigQuery.Enabled {
		s.mux.Handle("POST /v1/federated/query", s.requireAuth(auth.ScopeQueryRead, s.handleFederatedQuery))
	}
	s.mux.Handle("GET /v1/finops/attribution", s.requireAuth(auth.ScopeQueryRead, s.handleFinOpsReport))
	s.mux.Handle("GET /v1/advisors/indexes", s.requireAuth(auth.ScopeQueryRead, s.handleIndexRecommendations))
	s.mux.Handle("POST /v1/admin/reload", s.requireAuth(auth.ScopeAdmin, s.handleAdminReload))

	// Verified Semantic Layer (Business KPIs)
	if s.cfg.MetricsLayer.Enabled {
		s.mux.Handle("GET /v1/metrics-catalog", s.requireAuth(auth.ScopeQueryRead, s.handleMetricsCatalog))
		s.mux.Handle("POST /v1/metrics-catalog/{name}/query", s.requireAuth(auth.ScopeQueryRead, s.handleMetricQuery))
	}

	// Realtime SSE Push (Postgres LISTEN/NOTIFY + Broker)
	if s.cfg.Realtime.Enabled {
		s.mux.Handle("GET /v1/events", s.requireAuth(auth.ScopeQueryRead, s.handleRealtimeEvents))
		s.mux.Handle("POST /v1/events/publish", s.requireAuth(auth.ScopeQueryWrite, s.handleRealtimePublish))
	}

	// Declarative Auto-REST CRUD Layer
	if s.cfg.REST.Enabled {
		s.mux.Handle("GET /v1/rest/{entity}", s.requireAuth(auth.ScopeQueryRead, s.handleRESTCollection))
		s.mux.Handle("POST /v1/rest/{entity}", s.requireAuth(auth.ScopeQueryWrite, s.handleRESTCollection))
		s.mux.Handle("GET /v1/rest/{entity}/{id}", s.requireAuth(auth.ScopeQueryRead, s.handleRESTItem))
		s.mux.Handle("PATCH /v1/rest/{entity}/{id}", s.requireAuth(auth.ScopeQueryWrite, s.handleRESTItem))
		s.mux.Handle("DELETE /v1/rest/{entity}/{id}", s.requireAuth(auth.ScopeQueryWrite, s.handleRESTItem))
	}

	// Governed Polyglot Engines: Redis/Valkey KV, Document Store (Firestore/Mongo/Cosmos), & ClickHouse OLAP
	if s.cfg.KV.Enabled {
		s.mux.Handle("POST /v1/kv/get", s.requireAuth(auth.ScopeQueryRead, s.handleKVGet))
		s.mux.Handle("POST /v1/kv/set", s.requireAuth(auth.ScopeQueryWrite, s.handleKVSet))
		s.mux.Handle("DELETE /v1/kv/delete", s.requireAuth(auth.ScopeQueryWrite, s.handleKVDelete))
		s.mux.Handle("GET /v1/kv/keys", s.requireAuth(auth.ScopeQueryRead, s.handleKVScan))
		s.mux.Handle("POST /v1/kv/command", s.requireAuth(auth.ScopeQueryRead, s.handleKVCommand))
	}
	if s.cfg.DocStore.Enabled {
		s.mux.Handle("GET /v1/docs/collections", s.requireAuth(auth.ScopeQueryRead, s.handleDocCollections))
		s.mux.Handle("POST /v1/docs/find", s.requireAuth(auth.ScopeQueryRead, s.handleDocFind))
		s.mux.Handle("POST /v1/docs/insert", s.requireAuth(auth.ScopeQueryWrite, s.handleDocInsert))
		s.mux.Handle("POST /v1/docs/update", s.requireAuth(auth.ScopeQueryWrite, s.handleDocUpdate))
		s.mux.Handle("POST /v1/docs/delete", s.requireAuth(auth.ScopeQueryWrite, s.handleDocDelete))
	}
	if s.cfg.OLAP.Enabled {
		s.mux.Handle("POST /v1/olap/query", s.requireAuth(auth.ScopeQueryRead, s.handleOLAPQuery))
	}

	// RLS Posture Audit, Schema Drift, Behavioral Tripwire, JIT Break-Glass Tokens, Polyglot Join & Summarizer
	s.mux.Handle("GET /v1/schema/rls-audit", s.requireAuth(auth.ScopeQueryRead, s.handleRLSAudit))
	s.mux.Handle("GET /v1/schema/drift", s.requireAuth(auth.ScopeQueryRead, s.handleSchemaDrift))
	s.mux.Handle("POST /v1/schema/drift/baseline", s.requireAuth(auth.ScopeAdmin, s.handleSchemaDriftBaseline))
	s.mux.Handle("GET /v1/security/tripwire", s.requireAuth(auth.ScopeAdmin, s.handleTripwireStatus))
	s.mux.Handle("POST /v1/security/tripwire/unblock", s.requireAuth(auth.ScopeAdmin, s.handleTripwireUnblock))
	if s.cfg.Auth.JIT.Enabled {
		s.mux.Handle("POST /v1/tokens/jit", s.requireAuth(auth.ScopeAdmin, s.handleJITTokenMint))
		s.mux.Handle("GET /v1/tokens/jit", s.requireAuth(auth.ScopeAdmin, s.handleJITTokenList))
		s.mux.Handle("DELETE /v1/tokens/jit/{jti}", s.requireAuth(auth.ScopeAdmin, s.handleJITTokenRevoke))
	}
	s.mux.Handle("POST /v1/polyglot/join", s.requireAuth(auth.ScopeQueryRead, s.handlePolyglotJoin))
	s.mux.Handle("POST /v1/results/summarize", s.requireAuth(auth.ScopeQueryRead, s.handleResultSummarize))

	// Authenticated WebSocket wire tunnel
	s.mux.Handle("GET /v1/ws", s.requireAuth(auth.ScopeWS, s.wsTun.ServeHTTP))

	// Native MCP endpoint
	s.mux.Handle("GET /mcp", s.requireAuth(auth.ScopeMCP, s.mcpSrv.ServeHTTP))
	s.mux.Handle("POST /mcp", s.requireAuth(auth.ScopeMCP, s.mcpSrv.ServeHTTP))
}

// --- Request & Response DTOs ---

type cacheDirective struct {
	TTLMS int      `json:"ttl_ms,omitempty"`
	SWRMS int      `json:"swr_ms,omitempty"`
	Tags  []string `json:"tags,omitempty"`
}

type queryRequest struct {
	SQL            string          `json:"sql"`
	Params         []any           `json:"params,omitempty"`
	Database       string          `json:"database,omitempty"` // Named multi-DB profile (default: "default")
	Bookmark       string          `json:"bookmark,omitempty"` // RYOW consistency bookmark
	RowFormat      string          `json:"row_format,omitempty"`
	Mode           string          `json:"mode,omitempty"`
	MaxRows        int             `json:"max_rows,omitempty"`
	TimeoutMS      int             `json:"timeout_ms,omitempty"`
	DryRun         bool            `json:"dry_run,omitempty"`
	Cache          *cacheDirective `json:"cache,omitempty"`
	InvalidateTags []string        `json:"invalidate_tags,omitempty"`
}

type batchStatement struct {
	SQL     string `json:"sql"`
	Params  []any  `json:"params,omitempty"`
	MaxRows int    `json:"max_rows,omitempty"`
}

type batchRequest struct {
	Atomic         *bool            `json:"atomic,omitempty"` // default: true
	ReadOnly       bool             `json:"read_only,omitempty"`
	Isolation      string           `json:"isolation,omitempty"`
	RowFormat      string           `json:"row_format,omitempty"`
	TimeoutMS      int              `json:"timeout_ms,omitempty"`
	InvalidateTags []string         `json:"invalidate_tags,omitempty"`
	Statements     []batchStatement `json:"statements"`
}

type txBeginRequest struct {
	ReadOnly  bool   `json:"read_only,omitempty"`
	Isolation string `json:"isolation,omitempty"`
}

type vectorSearchDTO struct {
	Collection  string         `json:"collection"`
	Embedding   []float64      `json:"embedding,omitempty"`
	QueryText   string         `json:"query_text,omitempty"` // Server-side text embedding for 1-call text-to-RAG
	HybridQuery string         `json:"hybrid_query,omitempty"`
	Filter      map[string]any `json:"filter,omitempty"`
	TopK        int            `json:"top_k,omitempty"`
}

type cacheInvalidateDTO struct {
	Tags []string `json:"tags"`
}

type approveApprovalDTO struct {
	ApprovalToken string `json:"approval_token,omitempty"`
}

type rejectApprovalDTO struct {
	Reason string `json:"reason,omitempty"`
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
		"status":            "ready",
		"dialect":           s.engine.Dialect(),
		"has_read_replica":  s.engine.HasReadReplica(),
		"rls_enabled":       s.cfg.Database.RLS.Enabled,
		"pool":              s.engine.Stats(),
		"active_txs":        s.txMgr.ActiveCount(),
		"active_ws":         s.wsTun.ActiveCount(),
		"pending_approvals":  s.approvals.PendingCount(ctx),
		"approvals_backend":  s.approvals.BackendName(),
		"cache_entries":      s.swrCache.Size(),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	s.metrics.WritePrometheus(w, s.engine.Stats(), s.txMgr.ActiveCount(), s.wsTun.ActiveCount(), s.approvals.PendingCount(r.Context()), s.swrCache.Size())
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

	engine, dbName, err := s.resolveEngine(r, req.Database)
	if err != nil {
		s.writeEngineResolveError(w, r, err)
		return
	}

	// Cumulative agent work quota pre-flight check
	if qErr := s.quota.CheckPreFlight(principal.Subject); qErr != nil {
		s.recordAudit(r, principal, "http", "query", req.SQL, "", "blocked", qErr.Code, 0, 0, 0, 0, false, "")
		s.writeError(w, r, http.StatusTooManyRequests, qErr.Code, qErr.Message, qErr.Hint, true, "")
		return
	}

	sessionVars, rlsErr := principal.ResolveRLSSessionVars(s.cfg.Database.RLS)
	if rlsErr != nil {
		s.writeError(w, r, http.StatusForbidden, "RLS_CLAIM_MISSING", rlsErr.Error(), "Mint a token with the required RLS claim(s) in attrs (e.g. --attr tenant_id=acme).", false, "")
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

	// Dry-run executes mutations inside a rolled-back transaction (safe even for read-only reviewers).
	isReadOnly := !req.DryRun && (s.cfg.Guardrails.ReadOnlyGlobal || principal.ReadOnly || mode == "read")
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

	// Policy-as-Code ABAC & Change-Window Evaluation
	if !req.DryRun && len(s.cfg.Guardrails.ABACRules) > 0 {
		dec := guardrails.EvaluateABAC(s.cfg.Guardrails.ABACRules, guardrails.ABACContext{
			Principal: principal,
			Kind:      analysis.Kind,
			Database:  dbName,
			Channel:   "http",
		})
		if !dec.Allowed {
			code := "ABAC_POLICY_DENIED"
			hint := fmt.Sprintf("Blocked by ABAC rule %q.", dec.RuleName)
			if dec.RequireApproval {
				code = "ABAC_APPROVAL_REQUIRED"
				hint = fmt.Sprintf("Policy %q requires 2-phase human approval or dry_run=true.", dec.RuleName)
			}
			s.recordAudit(r, principal, "http", "query", req.SQL, "", "blocked", code, 0, 0, 0, 0, false, "")
			s.writeError(w, r, http.StatusForbidden, code, dec.Message, hint, false, "")
			return
		}
	}

	if s.cfg.Guardrails.BlockUnfilteredWrites && !req.DryRun && guardrails.HasUnfilteredWrite(req.SQL) {
		s.recordAudit(r, principal, "http", "query", req.SQL, "", "blocked", "UNFILTERED_WRITE_BLOCKED", 0, 0, 0, 0, false, "")
		s.writeError(w, r, http.StatusForbidden, "UNFILTERED_WRITE_BLOCKED", "UPDATE or DELETE without a WHERE clause is blocked by gateway policy", "Add an explicit WHERE filter (e.g. WHERE id = $1) and preview with dry_run=true first.", false, "")
		return
	}

	if !req.DryRun && analysis.Kind != guardrails.KindRead && analysis.Kind != guardrails.KindExplain {
		if !principal.HasScope(auth.ScopeQueryWrite) {
			s.writeError(w, r, http.StatusForbidden, "INSUFFICIENT_SCOPE", "mutating SQL requires 'query:write' scope", "Mint a token with scopes=['query:read','query:write'], or pass dry_run=true to preview safely.", false, "")
			return
		}
	}

	rowFormat, err := parseRowFormat(req.RowFormat)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_ROW_FORMAT", err.Error(), "Use row_format 'object' or 'array'.", false, "")
		return
	}

	// Per-tenant connection bulkhead & adaptive load shedding
	tenantKey, _ := principal.ClaimValue("tenant_id")
	releaseBulkhead, bhErr := s.bulkhead.Acquire(tenantKey)
	if bhErr != nil {
		s.metrics.ObserveBulkheadRejected()
		w.Header().Set("Retry-After", strconv.Itoa(s.bulkhead.RetryAfterSeconds()))
		s.writeError(w, r, http.StatusServiceUnavailable, "BULKHEAD_EXHAUSTED", bhErr.Error(), "Reduce concurrent in-flight queries for this tenant or retry after Retry-After seconds.", true, "")
		return
	}
	defer releaseBulkhead()

	timeout := s.effectiveTimeout(principal, req.TimeoutMS)
	qCtx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	maxRows := s.effectiveMaxRows(principal, req.MaxRows)
	ddmCtx := guardrails.ABACContext{Principal: principal, Kind: analysis.Kind, Database: dbName, Channel: "http"}

	// F2: Transactional Dry-Run Sandbox
	if req.DryRun {
		res, err := engine.DryRun(qCtx, req.SQL, req.Params, db.QueryOptions{
			MaxRows:     maxRows,
			RowFormat:   rowFormat,
			Target:      db.TargetPrimary,
			SessionVars: sessionVars,
		})
		if err != nil {
			s.recordAudit(r, principal, "http", "dry_run", req.SQL, "primary", "error", "DRY_RUN_FAILED", 0, 0, 0, 0, true, "")
			s.writeDBError(w, r, err)
			return
		}
		s.metrics.ObserveDryRun()
		redacted := s.redactor.RedactResultWithContext(res, false, ddmCtx)
		if redacted > 0 {
			s.metrics.ObservePIIRedacted(redacted)
		}
		s.recordAudit(r, principal, "http", "dry_run", req.SQL, string(res.Target), "ok", "", res.DurationMS, res.RowCount, res.RowsAffected, redacted, true, "")
		writeJSON(w, http.StatusOK, res)
		return
	}

	// F4: Pre-flight EXPLAIN Cost Gate + EXPLAIN Plan Regression Monitor + Cumulative Agent Cost Quota
	if analysis.Kind == guardrails.KindRead {
		est, costErr := guardrails.CheckQueryCost(qCtx, engine, s.cfg.Guardrails.CostGate, req.SQL, req.Params, sessionVars, false)
		if costErr != nil {
			s.metrics.ObserveCostGateBlocked()
			s.recordAudit(r, principal, "http", "query", req.SQL, "", "blocked", costErr.Code, 0, 0, 0, 0, false, "")
			s.writeError(w, r, http.StatusUnprocessableEntity, costErr.Code, costErr.Message, costErr.Hint, false, "")
			return
		}
		if s.cfg.Guardrails.PlanMonitor.Enabled && est.TotalCost > 0 {
			fp := audit.FingerprintSQL(req.SQL)
			hasSeq := est.HasLargeSeqScan || len(est.SeqScanRelations) > 0
			if reg := s.planMonitor.Observe(audit.FingerprintHash(fp), fp, est.TotalCost, est.PlanRows, hasSeq, ""); reg != nil {
				w.Header().Set("X-CloudSQL-Plan-Regression", reg.Severity)
				s.recordAudit(r, principal, "plan_monitor", "plan_regression", req.SQL, "", "warn", "PLAN_REGRESSION", 0, 0, 0, 0, false, "")
			}
		}
		if qErr := s.quota.CheckAndConsumeCost(principal.Subject, est.TotalCost); qErr != nil {
			s.recordAudit(r, principal, "http", "query", req.SQL, "", "blocked", qErr.Code, 0, 0, 0, 0, false, "")
			s.writeError(w, r, http.StatusTooManyRequests, qErr.Code, qErr.Message, qErr.Hint, true, "")
			return
		}
	}

	// RYOW, Multi-Read-Replica Pool & Replica-Lag-Aware Routing
	bookmark := req.Bookmark
	if bookmark == "" {
		bookmark = r.Header.Get("X-CloudSQL-Bookmark")
	}
	target := db.TargetPrimary
	routeReason := "primary_default"
	execEngine := engine
	var selectedReplicaNode *db.ReplicaNode
	wantsReplica := mode == "read" || (mode == "auto" && s.cfg.Database.AutoReadSplit && analysis.CanRouteToReplica())
	if wantsReplica {
		if node, poolReason := s.router.SelectReplicaPool(qCtx, dbName, principal.Subject, bookmark); node != nil {
			selectedReplicaNode = node
			execEngine = node.Engine
			target = db.TargetReplica
			routeReason = poolReason
		} else if poolReason != "no_replica_pool" {
			routeReason = poolReason
		} else if engine.HasReadReplica() {
			if ok, reason := s.router.ShouldRouteReplica(qCtx, dbName, engine, principal.Subject, bookmark); ok {
				target = db.TargetReplica
				routeReason = reason
			} else {
				routeReason = reason
			}
		}
	}
	w.Header().Set("X-CloudSQL-Route-Reason", routeReason)

	queryOpts := db.QueryOptions{
		MaxRows:     maxRows,
		RowFormat:   rowFormat,
		Target:      target,
		ReadOnlyTx:  isReadOnly && analysis.Kind == guardrails.KindRead,
		SessionVars: sessionVars,
	}

	// F8: Regional SWR Read-Through Cache with Singleflight Coalescing (strictly tenant-scoped!)
	var res *db.QueryResult
	var cacheStatusStr string
	execStart := time.Now()
	if req.Cache != nil && analysis.CanRouteToReplica() && s.cfg.Cache.Enabled && target == db.TargetReplica {
		tenantScope := dbName + "|" + tenantCacheScope(principal, sessionVars)
		cacheKey := cache.BuildKey(tenantScope, string(execEngine.Dialect()), req.SQL, req.Params, rowFormat, maxRows)
		entryOpts := cache.EntryOptions{
			TTL:  time.Duration(req.Cache.TTLMS) * time.Millisecond,
			SWR:  time.Duration(req.Cache.SWRMS) * time.Millisecond,
			Tags: req.Cache.Tags,
		}
		var cacheStatus cache.Status
		res, cacheStatus, err = s.swrCache.GetOrLoad(qCtx, cacheKey, entryOpts, func(loadCtx context.Context) (*db.QueryResult, error) {
			return execEngine.Query(loadCtx, req.SQL, req.Params, queryOpts)
		})
		cacheStatusStr = string(cacheStatus)
		s.metrics.ObserveCache(cacheStatusStr)
		w.Header().Set("X-CloudSQL-Cache", cacheStatusStr)
	} else {
		res, err = execEngine.Query(qCtx, req.SQL, req.Params, queryOpts)
	}
	if selectedReplicaNode != nil {
		selectedReplicaNode.RecordResult(time.Since(execStart), err)
	}

	if err != nil {
		s.metrics.ObserveQuery(target, false, 0)
		s.recordAudit(r, principal, "http", "query", req.SQL, string(target), "error", "QUERY_FAILED", 0, 0, 0, 0, false, cacheStatusStr)
		s.writeDBError(w, r, err)
		return
	}

	// Emit RYOW bookmark after any mutating query so immediate follow-up reads stay consistent.
	if analysis.Kind != guardrails.KindRead && analysis.Kind != guardrails.KindExplain {
		bm := s.router.RecordWrite(dbName, principal.Subject)
		w.Header().Set("X-CloudSQL-Bookmark", bm)
	}

	// Consume row-scan quota after execution.
	_ = s.quota.CheckAndConsumeRows(principal.Subject, int64(res.RowCount))

	if len(req.InvalidateTags) > 0 {
		s.swrCache.InvalidateTags(req.InvalidateTags)
	}

	redacted := s.redactor.RedactResultWithContext(res, false, ddmCtx)
	if redacted > 0 {
		s.metrics.ObservePIIRedacted(redacted)
	}
	s.metrics.ObserveQuery(res.Target, true, res.RowCount)
	s.finops.Record(finops.UsageEvent{
		Tenant:      tenantKey,
		Principal:   principal.Subject,
		WorkflowID:  r.Header.Get("X-CloudSQL-Workflow-Id"),
		DurationMS:  res.DurationMS,
		RowsScanned: int64(res.RowCount),
		CacheHit:    cacheStatusStr == "HIT" || cacheStatusStr == "STALE",
	})
	s.recordAudit(r, principal, "http", "query", req.SQL, string(res.Target), "ok", "", res.DurationMS, res.RowCount, res.RowsAffected, redacted, false, cacheStatusStr)
	writeJSON(w, http.StatusOK, res)
}

// handleQueryStream (F11) streams parameterized read queries as newline-delimited JSON (application/x-ndjson).
func (s *Server) handleQueryStream(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req queryRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Send JSON with a read-only 'sql' string and optional 'params'.", false, "")
		return
	}
	sessionVars, rlsErr := principal.ResolveRLSSessionVars(s.cfg.Database.RLS)
	if rlsErr != nil {
		s.writeError(w, r, http.StatusForbidden, "RLS_CLAIM_MISSING", rlsErr.Error(), "Authenticate with required RLS claims.", false, "")
		return
	}
	analysis, pErr := guardrails.Validate(req.SQL, guardrails.Options{
		ReadOnly:           true,
		BlockDDL:           true,
		AllowTxControl:     false,
		RequireExplainSafe: true,
	})
	if pErr != nil {
		s.writeError(w, r, http.StatusForbidden, pErr.Code, pErr.Message, pErr.Hint, false, "")
		return
	}

	qCtx, cancel := context.WithTimeout(r.Context(), s.effectiveTimeout(principal, req.TimeoutMS))
	defer cancel()
	if _, costErr := guardrails.CheckQueryCost(qCtx, s.engine, s.cfg.Guardrails.CostGate, req.SQL, req.Params, sessionVars, false); costErr != nil {
		s.metrics.ObserveCostGateBlocked()
		s.recordAudit(r, principal, "stream", "query_stream", req.SQL, "", "blocked", costErr.Code, 0, 0, 0, 0, false, "")
		s.writeError(w, r, http.StatusUnprocessableEntity, costErr.Code, costErr.Message, costErr.Hint, false, "")
		return
	}

	target := db.TargetPrimary
	if s.engine.HasReadReplica() && s.cfg.Database.AutoReadSplit && analysis.CanRouteToReplica() {
		target = db.TargetReplica
	}
	res, err := s.engine.Query(qCtx, req.SQL, req.Params, db.QueryOptions{
		MaxRows:     s.effectiveMaxRows(principal, req.MaxRows),
		RowFormat:   db.RowFormatObject,
		Target:      target,
		ReadOnlyTx:  true,
		SessionVars: sessionVars,
	})
	if err != nil {
		s.writeDBError(w, r, err)
		return
	}
	redacted := s.redactor.RedactResultWithContext(res, false, guardrails.ABACContext{Principal: principal, Channel: "stream"})
	if redacted > 0 {
		s.metrics.ObservePIIRedacted(redacted)
	}
	s.metrics.ObserveQuery(res.Target, true, res.RowCount)
	s.recordAudit(r, principal, "stream", "query_stream", req.SQL, string(res.Target), "ok", "", res.DurationMS, res.RowCount, 0, redacted, false, "")

	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	flusher, canFlush := w.(http.Flusher)

	_ = enc.Encode(map[string]any{"type": "meta", "columns": res.Columns, "target": res.Target})
	if canFlush {
		flusher.Flush()
	}
	for _, row := range res.Rows {
		_ = enc.Encode(map[string]any{"type": "row", "data": row})
		if canFlush {
			flusher.Flush()
		}
	}
	_ = enc.Encode(map[string]any{
		"type":        "done",
		"row_count":   res.RowCount,
		"truncated":   res.Truncated,
		"duration_ms": res.DurationMS,
	})
	if canFlush {
		flusher.Flush()
	}
}

// handleSQLLint (F14) runs static SQL safety & performance linting without touching Cloud SQL.
func (s *Server) handleSQLLint(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SQL string `json:"sql"`
	}
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Send { \"sql\": \"...\" }.", false, "")
		return
	}
	report := guardrails.LintSQL(req.SQL, s.engine.Dialect())
	writeJSON(w, http.StatusOK, report)
}

// handleAuditLog (F12) returns secret-free recent query, guardrail, and approval forensics.
func (s *Server) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events := s.auditLog.Query(audit.Filter{
		Principal: r.URL.Query().Get("principal"),
		Tenant:    r.URL.Query().Get("tenant"),
		Channel:   r.URL.Query().Get("channel"),
		Status:    r.URL.Query().Get("status"),
		Limit:     limit,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events,
		"count":  len(events),
	})
}

// handleQueryStats (F13) exposes normalized SQL fingerprint telemetry & per-tenant attribution.
func (s *Server) handleQueryStats(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, http.StatusOK, map[string]any{
		"fingerprints": s.auditLog.TopFingerprints(limit),
		"tenants":      s.auditLog.TenantBreakdown(),
	})
}

// handleCapabilities (F15) lets SDKs and AI agents negotiate enabled gateway features cleanly.
func (s *Server) handleCapabilities(w http.ResponseWriter, _ *http.Request) {
	vecNames := make([]string, 0, len(s.cfg.Vector.Collections))
	for _, vc := range s.cfg.Vector.Collections {
		vecNames = append(vecNames, vc.Name)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":            version.Version,
		"dialect":            s.engine.Dialect(),
		"databases":          s.router.Names(),
		"has_read_replica":   s.engine.HasReadReplica(),
		"rls_enabled":        s.cfg.Database.RLS.Enabled,
		"cost_gate_enabled":  s.cfg.Guardrails.CostGate.Enabled,
		"quota_enabled":      s.cfg.Guardrails.Quota.Enabled,
		"abac_rules_count":   len(s.cfg.Guardrails.ABACRules),
		"pii_redaction":      s.cfg.Guardrails.PII.Enabled,
		"xml_mcp_fencing":    s.cfg.Guardrails.PII.FenceMCPOutput,
		"approvals_backend":  s.approvals.BackendName(),
		"swr_cache_enabled":  s.cfg.Cache.Enabled,
		"cache_backend":      s.cfg.Cache.Backend,
		"ndjson_streaming":   true,
		"sql_linter":         true,
		"audit_telemetry":    s.cfg.Audit.Enabled,
		"realtime_sse":       s.cfg.Realtime.Enabled,
		"postgres_cdc":       s.cfg.Realtime.PostgresListen,
		"rest_crud_enabled":  s.cfg.REST.Enabled,
		"graphql_enabled":    s.cfg.GraphQL.Enabled,
		"pgwire_enabled":     s.cfg.PGWire.Enabled,
		"bulkhead_enabled":   s.cfg.Guardrails.Bulkhead.Enabled,
		"plan_monitor":       s.cfg.Guardrails.PlanMonitor.Enabled,
		"oauth21_metadata":   s.cfg.Auth.OAuth21.Enabled || true,
		"semantic_metrics":   len(s.cfg.MetricsLayer.Metrics),
		"sandbox_pitr":       s.cfg.Sandbox.Enabled,
		"server_embedder":    s.embedder != nil,
		"vector_collections": vecNames,
		"mcp_enabled":        s.cfg.MCP.Enabled,
		"mcp_protocol":       mcp.ProtocolVersion,
		"ws_tunnel_enabled":  s.cfg.WebSocket.Enabled,
		"tx_enabled":         s.cfg.Tx.Enabled,
		"otel_tracing":          s.cfg.Tracing.Enabled,
		"otlp_export":           s.cfg.Tracing.OTLPEndpoint != "",
		"a2a_enabled":           s.cfg.A2A.Enabled,
		"memory_bank":           s.cfg.Memory.Enabled,
		"semantic_cache":        s.cfg.Cache.Semantic.Enabled,
		"iap_auth":              s.cfg.Auth.IAP.Enabled,
		"secret_rotation":       s.cfg.Auth.SecretRotation.Enabled,
		"replica_pool_nodes":    len(s.router.ReplicaPoolStatus("default")),
		"cloud_provider":        s.cfg.Database.Provider,
		"jwks_providers":        len(s.cfg.Auth.JWKSProviders),
		"kv_engine":             s.cfg.KV.Enabled,
		"docstore_engine":       s.cfg.DocStore.Enabled,
		"olap_engine":           s.cfg.OLAP.Enabled,
		"rls_posture_audit":     true,
		"schema_drift":          true,
		"tripwire_firewall":     s.cfg.Guardrails.Tripwire.Enabled,
		"jit_tokens":            s.cfg.Auth.JIT.Enabled,
		"polyglot_join":         true,
		"adaptive_summarizer":   true,
		"cloud_tasks":           s.cfg.CloudTasks.Enabled,
		"migrations_guard":      s.cfg.Migrations.Enabled,
		"bigquery_federated":    s.cfg.BigQuery.Enabled,
		"finops_attribution":    s.cfg.FinOps.Enabled,
		"cloud_dlp":             s.cfg.Guardrails.PII.DLP.Enabled,
		"index_advisor":         true,
	})
}

func (s *Server) recordAudit(
	r *http.Request,
	p auth.Principal,
	channel, action, rawSQL, target, status, errCode string,
	durMS float64,
	rowCount int,
	rowsAffected int64,
	piiRedacted int,
	dryRun bool,
	cacheStatus string,
) {
	tenant, _ := p.ClaimValue("tenant_id")
	if s.tripwire != nil && s.tripwire.Enabled() {
		if status == "blocked" {
			s.tripwire.RecordDenial(p.Subject, tenant, errCode)
		} else if status == "ok" {
			s.tripwire.RecordActivity(p.Subject, tenant, int64(rowCount), piiRedacted)
		}
	}
	if !s.cfg.Audit.Enabled || s.auditLog == nil {
		return
	}
	s.auditLog.Record(audit.Event{
		RequestID:      requestIDFromContext(r.Context()),
		Principal:      p.Subject,
		Tenant:         tenant,
		Channel:        channel,
		Action:         action,
		SQLFingerprint: audit.FingerprintSQL(rawSQL),
		Target:         target,
		Status:         status,
		ErrorCode:      errCode,
		DurationMS:     durMS,
		RowCount:       rowCount,
		RowsAffected:   rowsAffected,
		PIIRedacted:    piiRedacted,
		DryRun:         dryRun,
		CacheStatus:    cacheStatus,
	})
}

func (s *Server) handleBatch(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	var req batchRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Send JSON with a non-empty 'statements' array.", false, "")
		return
	}
	sessionVars, rlsErr := principal.ResolveRLSSessionVars(s.cfg.Database.RLS)
	if rlsErr != nil {
		s.writeError(w, r, http.StatusForbidden, "RLS_CLAIM_MISSING", rlsErr.Error(), "Mint a token containing required RLS claims.", false, "")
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
			Isolation:   req.Isolation,
			ReadOnly:    isReadOnly || allReplicaSafe,
			SessionVars: sessionVars,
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
				MaxRows:     s.effectiveMaxRows(principal, st.MaxRows),
				RowFormat:   rowFormat,
				SessionVars: sessionVars,
			})
			if err != nil {
				s.metrics.ObserveQuery(db.TargetPrimary, false, 0)
				_ = dbTx.Rollback(context.Background())
				rolledBack = true
				s.writeDBError(w, r, err)
				return
			}
			if n := s.redactor.RedactResult(res, false); n > 0 {
				s.metrics.ObservePIIRedacted(n)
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
				MaxRows:     s.effectiveMaxRows(principal, st.MaxRows),
				RowFormat:   rowFormat,
				Target:      target,
				ReadOnlyTx:  isReadOnly,
				SessionVars: sessionVars,
			})
			if err != nil {
				s.metrics.ObserveQuery(target, false, 0)
				s.writeDBError(w, r, err)
				return
			}
			if n := s.redactor.RedactResult(res, false); n > 0 {
				s.metrics.ObservePIIRedacted(n)
			}
			s.metrics.ObserveQuery(res.Target, true, res.RowCount)
			results = append(results, res)
		}
	}

	if len(req.InvalidateTags) > 0 {
		s.swrCache.InvalidateTags(req.InvalidateTags)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"atomic":  atomicMode,
		"results": results,
	})
}

func (s *Server) handleTxBegin(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	sessionVars, rlsErr := principal.ResolveRLSSessionVars(s.cfg.Database.RLS)
	if rlsErr != nil {
		s.writeError(w, r, http.StatusForbidden, "RLS_CLAIM_MISSING", rlsErr.Error(), "Authenticate with required RLS claims.", false, "")
		return
	}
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
		Isolation:   req.Isolation,
		ReadOnly:    readOnly,
		SessionVars: sessionVars,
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
	if n := s.redactor.RedactResult(res, false); n > 0 {
		s.metrics.ObservePIIRedacted(n)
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

func (s *Server) handleSchemaSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	neighbors := r.URL.Query().Get("neighbors") != "false"

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	res, err := s.schemaIdx.Search(ctx, q, limit, neighbors)
	if err != nil {
		s.writeDBError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSchemaDescribe(w http.ResponseWriter, r *http.Request) {
	table := r.PathValue("table")
	schemaName := r.URL.Query().Get("schema")
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	cols, err := s.engine.DescribeTable(ctx, schemaName, table)
	if err != nil {
		s.writeError(w, r, http.StatusNotFound, "TABLE_NOT_FOUND", err.Error(), "Call GET /v1/schema/search to discover tables.", false, "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schema":  schemaName,
		"table":   table,
		"columns": cols,
	})
}

func (s *Server) handleVectorSearch(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	sessionVars, rlsErr := principal.ResolveRLSSessionVars(s.cfg.Database.RLS)
	if rlsErr != nil {
		s.writeError(w, r, http.StatusForbidden, "RLS_CLAIM_MISSING", rlsErr.Error(), "Authenticate with required RLS claims.", false, "")
		return
	}

	var req vectorSearchDTO
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Provide collection and numeric embedding array.", false, "")
		return
	}
	colCfg, ok := s.vecCols[req.Collection]
	if !ok {
		s.writeError(w, r, http.StatusNotFound, "UNKNOWN_COLLECTION", fmt.Sprintf("vector collection %q is not configured", req.Collection), "Configure vector.collections in cloudsql-edge.yaml.", false, "")
		return
	}
	topK := req.TopK
	if topK <= 0 {
		topK = s.cfg.Vector.DefaultTopK
	}
	if s.cfg.Vector.MaxTopK > 0 && topK > s.cfg.Vector.MaxTopK {
		topK = s.cfg.Vector.MaxTopK
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.effectiveTimeout(principal, 0))
	defer cancel()

	// Server-side text-to-hybrid-RAG embedding when query_text is supplied instead of raw embedding.
	emb := req.Embedding
	embeddedCalls := int64(0)
	if len(emb) == 0 && strings.TrimSpace(req.QueryText) != "" {
		if s.embedder == nil {
			s.writeError(w, r, http.StatusBadRequest, "EMBEDDER_NOT_CONFIGURED", "query_text requires vector.embedder.provider (gemini or mock)", "Configure vector.embedder or pass a precomputed 'embedding' array.", false, "")
			return
		}
		var embErr error
		emb, embErr = s.embedder.Embed(ctx, req.QueryText, colCfg.Dimensions)
		if embErr != nil {
			s.writeError(w, r, http.StatusBadGateway, "EMBEDDING_FAILED", embErr.Error(), "Check vector.embedder credentials and network connectivity.", true, "")
			return
		}
		embeddedCalls = 1
		if req.HybridQuery == "" {
			req.HybridQuery = req.QueryText
		}
	}

	// Tenant-isolated Vector Semantic Cache check (returns <2ms on conceptually identical repeat agent queries!)
	tenantScope := tenantCacheScope(principal, sessionVars)
	tenant, _ := principal.ClaimValue("tenant_id")
	if s.cfg.Cache.Semantic.Enabled && len(req.Filter) == 0 {
		if cached, sim, hit := s.semCache.Lookup(tenantScope, req.Collection, emb); hit {
			w.Header().Set("X-CloudSQL-Cache", "SEMANTIC_HIT")
			w.Header().Set("X-CloudSQL-Semantic-Score", fmt.Sprintf("%.4f", sim))
			s.metrics.ObserveCache("SEMANTIC_HIT")
			s.finops.Record(finops.UsageEvent{
				Tenant:           tenant,
				Principal:        principal.Subject,
				WorkflowID:       r.Header.Get("X-CloudSQL-Workflow-Id"),
				EmbeddingCalls:   embeddedCalls,
				SemanticCacheHit: true,
			})
			writeJSON(w, http.StatusOK, cached)
			return
		}
	}

	startVec := time.Now()
	matches, err := s.engine.VectorSearch(ctx, colCfg, db.VectorSearchRequest{
		Collection:  req.Collection,
		Embedding:   emb,
		HybridQuery: req.HybridQuery,
		Filter:      req.Filter,
		TopK:        topK,
		SessionVars: sessionVars,
	})
	if err != nil {
		s.writeDBError(w, r, err)
		return
	}
	payload := map[string]any{
		"collection": req.Collection,
		"matches":    matches,
	}
	if s.cfg.Cache.Semantic.Enabled && len(req.Filter) == 0 {
		s.semCache.Put(tenantScope, req.Collection, emb, payload, []string{req.Collection})
		w.Header().Set("X-CloudSQL-Cache", "MISS")
	}
	s.finops.Record(finops.UsageEvent{
		Tenant:         tenant,
		Principal:      principal.Subject,
		WorkflowID:     r.Header.Get("X-CloudSQL-Workflow-Id"),
		DurationMS:     float64(time.Since(startVec).Microseconds()) / 1000.0,
		RowsScanned:    int64(len(matches)),
		EmbeddingCalls: embeddedCalls,
	})
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleAdvisors(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	findings, err := s.engine.HealthAdvisors(ctx)
	if err != nil {
		s.writeDBError(w, r, err)
		return
	}
	slow, slowErr := s.engine.SlowQueries(ctx, limit)
	resp := map[string]any{
		"dialect":          s.engine.Dialect(),
		"findings":         findings,
		"plan_regressions": s.planMonitor.Regressions(),
	}
	if slowErr == nil {
		resp["slow_queries"] = slow
	} else {
		resp["slow_queries_warning"] = slowErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCacheInvalidate(w http.ResponseWriter, r *http.Request) {
	var req cacheInvalidateDTO
	if err := s.decodeJSON(w, r, &req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Send { \"tags\": [\"...\"] }.", false, "")
		return
	}
	evicted := s.swrCache.InvalidateTags(req.Tags)
	writeJSON(w, http.StatusOK, map[string]any{
		"evicted": evicted,
		"tags":    req.Tags,
	})
}

func (s *Server) handleApprovalsList(w http.ResponseWriter, r *http.Request) {
	statusFilter := approvals.Status(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status"))))
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	list, err := s.approvals.List(ctx, statusFilter)
	if err != nil {
		s.writeDBError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"backend":   s.approvals.BackendName(),
		"approvals": list,
		"count":     len(list),
	})
}

func (s *Server) handleApprovalApprove(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	var req approveApprovalDTO
	if r.Body != nil && r.ContentLength != 0 {
		if err := s.decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", err.Error(), "Optionally pass { \"approval_token\": \"cse_apr_v1...\" }.", false, "")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	prop, err := s.approvals.Approve(ctx, id, principal.Subject, req.ApprovalToken, s.engine, s.cfg.Guardrails.DefaultMaxRows)
	if err != nil {
		switch {
		case errors.Is(err, approvals.ErrInvalidApprovalToken):
			s.writeError(w, r, http.StatusForbidden, "INVALID_APPROVAL_TOKEN", err.Error(), "Pass the exact unmodified approval_token returned when the proposal was created.", false, "")
		case errors.Is(err, approvals.ErrApprovalNotFound):
			s.writeError(w, r, http.StatusNotFound, "APPROVAL_NOT_FOUND", err.Error(), "List active proposals with GET /v1/approvals.", false, "")
		case errors.Is(err, approvals.ErrApprovalResolved):
			s.writeError(w, r, http.StatusConflict, "APPROVAL_ALREADY_RESOLVED", err.Error(), "", false, "")
		default:
			s.writeDBError(w, r, err)
		}
		return
	}
	writeJSON(w, http.StatusOK, prop)
}

func (s *Server) handleApprovalReject(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	var req rejectApprovalDTO
	if r.Body != nil && r.ContentLength != 0 {
		_ = s.decodeJSON(w, r, &req)
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	prop, err := s.approvals.Reject(ctx, id, principal.Subject, req.Reason)
	if err != nil {
		switch {
		case errors.Is(err, approvals.ErrApprovalNotFound):
			s.writeError(w, r, http.StatusNotFound, "APPROVAL_NOT_FOUND", err.Error(), "", false, "")
		case errors.Is(err, approvals.ErrApprovalResolved):
			s.writeError(w, r, http.StatusConflict, "APPROVAL_ALREADY_RESOLVED", err.Error(), "", false, "")
		default:
			s.writeError(w, r, http.StatusInternalServerError, "APPROVAL_ERROR", err.Error(), "", false, "")
		}
		return
	}
	writeJSON(w, http.StatusOK, prop)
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

func (sr *statusRecorder) Unwrap() http.ResponseWriter { return sr.ResponseWriter }

func (sr *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := sr.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support hijacking")
	}
	return hj.Hijack()
}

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

		if origin := r.Header.Get("Origin"); origin != "" && s.isOriginAllowed(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-CloudSQL-Edge-Token, X-CloudSQL-Database, X-CloudSQL-Bookmark, X-CloudSQL-Workflow-Id, X-Goog-IAP-JWT-Assertion, X-Request-Id, traceparent")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Max-Age", "3600")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		ctx := context.WithValue(r.Context(), reqIDKey{}, reqID)
		if s.cfg.Tracing.Enabled {
			var span interface{ End(...interface{}) }
			_ = span
			spanCtx, otelSpan := observability.StartHTTPSpan(r.WithContext(ctx), r.Method+" "+r.URL.Path)
			defer otelSpan.End()
			observability.InjectTraceHeaders(spanCtx, w.Header())
			ctx = spanCtx
		}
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
			} else if errors.Is(err, auth.ErrInvalidAudience) {
				code = "INVALID_AUDIENCE"
				hint = "Token audience/resource indicator must match auth.oauth21.resource_url (RFC 8707)."
			} else if errors.Is(err, auth.ErrTokenExhaustedOrRevoked) {
				code = "TOKEN_EXHAUSTED_OR_REVOKED"
				hint = "This JIT break-glass token has reached its max_uses limit or been revoked."
			}
			// RFC 9728 OAuth 2.1 Protected Resource Metadata discovery header for MCP 2026 clients.
			base := strings.TrimRight(s.cfg.Server.PublicBaseURL, "/")
			if base == "" && r.Host != "" {
				base = "http://" + r.Host
			}
			if base != "" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="cloudsql-edge", resource_metadata="%s/.well-known/oauth-protected-resource"`, base))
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

		// Behavioral Anomaly & Data-Exfiltration Agent Firewall (admins calling /v1/security/tripwire exempt so they can unblock!)
		if s.tripwire != nil && s.tripwire.Enabled() && !(principal.HasScope(auth.ScopeAdmin) && strings.HasPrefix(r.URL.Path, "/v1/security/tripwire")) {
			blocked, downgradeRO, reason := s.tripwire.Check(principal.Subject)
			if blocked {
				s.writeError(w, r, http.StatusForbidden, "AGENT_QUARANTINED",
					"principal temporarily quarantined by behavioral exfiltration firewall: "+reason,
					"Contact an administrator to review /v1/security/tripwire and unblock if legitimate.", false, "")
				return
			}
			if downgradeRO {
				principal.ReadOnly = true
			}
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

func tenantCacheScope(p auth.Principal, sessionVars map[string]string) string {
	if len(sessionVars) > 0 {
		b, _ := json.Marshal(sessionVars)
		return "rls:" + string(b)
	}
	if tid, ok := p.ClaimValue("tenant_id"); ok {
		return "tenant:" + tid
	}
	return "global"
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
	hint := "Check SQL syntax, parameter placeholders ($1 for Postgres, ? for MySQL), and table/column names via GET /v1/schema/search."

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
