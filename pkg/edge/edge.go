// Package edge provides an embeddable, zero-CLI Go library for running cloudsql-edge
// directly inside Go applications, Cloud Run services, and Google ADK for Go agents.
//
// Users can import this package directly without spawning the cloudsql-edge CLI binary:
//
//	gw, err := edge.Open(ctx, edge.Options{
//	    Engine: "postgres", Provider: "aws", Host: "prod.rds.amazonaws.com",
//	    AWSRegion: "us-east-1", User: "iam_agent", Database: "appdb", IAMAuth: true,
//	    EnableKV: true, EnableDocStore: true, EnableOLAP: true,
//	})
package edge

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/docstore"
	"github.com/aBITnav/cloudsql-edge/internal/finops"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/httpapi"
	"github.com/aBITnav/cloudsql-edge/internal/kv"
	"github.com/aBITnav/cloudsql-edge/internal/mcp"
	"github.com/aBITnav/cloudsql-edge/internal/memory"
	"github.com/aBITnav/cloudsql-edge/internal/olap"
	"github.com/aBITnav/cloudsql-edge/internal/polyglot"
	"github.com/aBITnav/cloudsql-edge/internal/schema"
)

// Options configures an embedded in-process cloudsql-edge Gateway (no CLI required).
type Options struct {
	// ConfigFile optionally loads a full YAML config file before applying inline overrides.
	ConfigFile string

	// SQL Database settings (supports GCP Cloud SQL, AWS RDS/Aurora, Azure Postgres/MySQL/SQL, direct DSN, or mock)
	Engine    string // "postgres" | "mysql" | "sqlserver" | "mock"
	Provider  string // "gcp" | "aws" | "azure" | "generic"
	Instance  string // GCP project:region:instance
	Host      string // AWS RDS/Aurora or Azure Flexible Server hostname
	Port      int
	AWSRegion string
	Database  string
	User      string
	Password  string
	DirectDSN string
	IAMAuth   bool

	// Security & Guardrails
	EnableRLS             bool
	RequireTenantClaim    bool
	EnablePIIRedaction    bool
	BlockDDL              bool
	BlockUnfilteredWrites bool
	ReadOnly              bool

	// Polyglot Engines & Agentic Features
	EnableKV       bool
	KVBackend      string // "mock" | "redis"
	KVAddr         string
	KVPassword     string
	KVTLS          bool
	EnableDocStore bool
	DocBackend     string // "mock" | "firestore" | "http"
	DocEndpoint    string
	DocProject     string
	EnableOLAP     bool
	OLAPBackend    string // "mock" | "clickhouse"
	OLAPEndpoint   string
	EnableMemory   bool
	EnableFinOps   bool
	EnableMCPRead  bool

	Logger *slog.Logger
}

// Caller identifies the authenticated principal / tenant invoking embedded in-process methods.
type Caller struct {
	Subject    string
	TenantID   string
	Role       string
	ReadOnly   bool
	Scopes     []string
	Attributes map[string]string
}

func (c Caller) toPrincipal() auth.Principal {
	attrs := make(map[string]string, len(c.Attributes)+2)
	for k, v := range c.Attributes {
		attrs[k] = v
	}
	if c.TenantID != "" {
		attrs["tenant_id"] = c.TenantID
	}
	if c.Role != "" {
		attrs["role"] = c.Role
	}
	scopes := c.Scopes
	if len(scopes) == 0 {
		if c.ReadOnly {
			scopes = []string{auth.ScopeQueryRead, auth.ScopeMCP}
		} else {
			scopes = []string{auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeTx, auth.ScopeMCP, auth.ScopeApprove}
		}
	}
	sub := c.Subject
	if sub == "" {
		sub = "embedded-agent"
	}
	return auth.Principal{
		Subject:    sub,
		AuthMethod: "embedded",
		Scopes:     scopes,
		ReadOnly:   c.ReadOnly,
		Attributes: attrs,
	}
}

// Gateway is an embeddable, thread-safe in-process cloudsql-edge instance usable without any CLI process.
type Gateway struct {
	cfg    config.Config
	srv    *httpapi.Server
	engine db.Engine
}

// Open initializes an embeddable in-process Gateway from inline Options or a YAML config file.
func Open(ctx context.Context, opts Options) (*Gateway, error) {
	var (
		cfg config.Config
		err error
	)
	if opts.ConfigFile != "" {
		cfg, err = config.Load(opts.ConfigFile)
		if err != nil {
			return nil, err
		}
	} else {
		cfg = config.Default()
		cfg.Environment = "development"
		cfg.Auth.AllowInsecureDev = true
		cfg.Database.Engine = config.EngineMock
		cfg.MCP.EnableReadOnlySQL = true
		cfg.Memory.Enabled = true
		cfg.FinOps.Enabled = true
	}

	if opts.Engine != "" {
		cfg.Database.Engine = config.EngineKind(strings.ToLower(opts.Engine))
	}
	if opts.Provider != "" {
		cfg.Database.Provider = config.CloudProvider(strings.ToLower(opts.Provider))
	}
	if opts.Instance != "" {
		cfg.Database.Instance = opts.Instance
	}
	if opts.Host != "" {
		cfg.Database.Host = opts.Host
	}
	if opts.Port > 0 {
		cfg.Database.Port = opts.Port
	}
	if opts.AWSRegion != "" {
		cfg.Database.AWSRegion = opts.AWSRegion
	}
	if opts.Database != "" {
		cfg.Database.Database = opts.Database
	}
	if opts.User != "" {
		cfg.Database.User = opts.User
	}
	if opts.Password != "" {
		cfg.Database.Password = opts.Password
	}
	if opts.DirectDSN != "" {
		cfg.Database.DirectDSN = opts.DirectDSN
	}
	if opts.IAMAuth {
		cfg.Database.IAMAuth = true
	}
	if opts.EnableRLS {
		cfg.Database.RLS.Enabled = true
		if cfg.Database.RLS.SessionVars == nil {
			cfg.Database.RLS.SessionVars = map[string]string{"app.current_tenant": "${claim.tenant_id}"}
		}
		if opts.RequireTenantClaim {
			cfg.Database.RLS.RequireClaims = []string{"tenant_id"}
		}
	}
	if opts.EnablePIIRedaction {
		cfg.Guardrails.PII.Enabled = true
		cfg.Guardrails.PII.ApplyToHTTP = true
		cfg.Guardrails.PII.ApplyToMCP = true
		cfg.Guardrails.PII.ScrubPatterns = true
	}
	if opts.BlockDDL {
		cfg.Guardrails.BlockDDL = true
	}
	if opts.BlockUnfilteredWrites {
		cfg.Guardrails.BlockUnfilteredWrites = true
	}
	if opts.ReadOnly {
		cfg.Guardrails.ReadOnlyGlobal = true
	}
	if opts.EnableKV {
		cfg.KV.Enabled = true
		if opts.KVBackend != "" {
			cfg.KV.Backend = opts.KVBackend
		}
		if opts.KVAddr != "" {
			cfg.KV.Addr = opts.KVAddr
		}
		if opts.KVPassword != "" {
			cfg.KV.Password = opts.KVPassword
		}
		cfg.KV.TLS = opts.KVTLS
	}
	if opts.EnableDocStore {
		cfg.DocStore.Enabled = true
		if opts.DocBackend != "" {
			cfg.DocStore.Backend = opts.DocBackend
		}
		if opts.DocEndpoint != "" {
			cfg.DocStore.Endpoint = opts.DocEndpoint
		}
		if opts.DocProject != "" {
			cfg.DocStore.Project = opts.DocProject
		}
	}
	if opts.EnableOLAP {
		cfg.OLAP.Enabled = true
		if opts.OLAPBackend != "" {
			cfg.OLAP.Backend = opts.OLAPBackend
		}
		if opts.OLAPEndpoint != "" {
			cfg.OLAP.Endpoint = opts.OLAPEndpoint
		}
	}
	if opts.EnableMemory {
		cfg.Memory.Enabled = true
	}
	if opts.EnableFinOps {
		cfg.FinOps.Enabled = true
	}
	if opts.EnableMCPRead {
		cfg.MCP.EnableReadOnlySQL = true
	}

	eng, err := db.Open(ctx, cfg.Database)
	if err != nil {
		return nil, fmt.Errorf("open database engine: %w", err)
	}
	authenticator, err := auth.NewAuthenticator(cfg.Auth, nil)
	if err != nil {
		_ = eng.Close()
		return nil, fmt.Errorf("init authenticator: %w", err)
	}
	srv := httpapi.NewServer(cfg, eng, authenticator, opts.Logger)
	return &Gateway{cfg: cfg, srv: srv, engine: eng}, nil
}

// OpenEmbeddedMock opens a fully featured in-memory Gateway (SQL + Redis/KV + DocStore + OLAP + Memory + FinOps)
// ideal for zero-CLI agent development, Google ADK toolsets, and deterministic unit testing.
func OpenEmbeddedMock(ctx context.Context) (*Gateway, error) {
	return Open(ctx, Options{
		Engine:                "mock",
		EnableRLS:             true,
		EnablePIIRedaction:    true,
		BlockDDL:              true,
		BlockUnfilteredWrites: true,
		EnableKV:              true,
		KVBackend:             "mock",
		EnableDocStore:        true,
		DocBackend:            "mock",
		EnableOLAP:            true,
		OLAPBackend:           "mock",
		EnableMemory:          true,
		EnableFinOps:          true,
		EnableMCPRead:         true,
	})
}

// Close releases database pools, transactions, sandboxes, and audit sinks cleanly.
func (g *Gateway) Close(ctx context.Context) error {
	if g.srv != nil {
		g.srv.Close(ctx)
	}
	if g.engine != nil {
		return g.engine.Close()
	}
	return nil
}

// Handler returns an embeddable http.Handler so Go web frameworks can mount cloudsql-edge directly.
func (g *Gateway) Handler() http.Handler { return g.srv.Handler() }

// Query executes a governed SQL query directly in-process with guardrails, RLS, and PII redaction.
func (g *Gateway) Query(ctx context.Context, caller Caller, sqlText string, params []any) (*db.QueryResult, error) {
	p := caller.toPrincipal()
	if _, pErr := guardrails.Validate(sqlText, guardrails.Options{
		ReadOnly:            g.cfg.Guardrails.ReadOnlyGlobal || p.ReadOnly,
		AllowMultiStatement: g.cfg.Guardrails.AllowMultiStatement,
		BlockDDL:            g.cfg.Guardrails.BlockDDL,
	}); pErr != nil {
		return nil, pErr
	}
	sessionVars, err := p.ResolveRLSSessionVars(g.cfg.Database.RLS)
	if err != nil {
		return nil, err
	}
	res, err := g.engine.Query(ctx, sqlText, params, db.QueryOptions{
		MaxRows:     g.cfg.Guardrails.DefaultMaxRows,
		SessionVars: sessionVars,
		ReadOnlyTx:  p.ReadOnly,
	})
	if err != nil {
		return nil, err
	}
	g.srv.Redactor().RedactResultWithContext(res, false, guardrails.ABACContext{Principal: p, Channel: "embedded"})
	return res, nil
}

// DryRun previews a SQL mutation inside BEGIN ... ROLLBACK without committing changes.
func (g *Gateway) DryRun(ctx context.Context, caller Caller, sqlText string, params []any) (*db.QueryResult, error) {
	p := caller.toPrincipal()
	if _, pErr := guardrails.Validate(sqlText, guardrails.Options{
		ReadOnly:            false,
		AllowMultiStatement: g.cfg.Guardrails.AllowMultiStatement,
		BlockDDL:            g.cfg.Guardrails.BlockDDL,
	}); pErr != nil {
		return nil, pErr
	}
	sessionVars, err := p.ResolveRLSSessionVars(g.cfg.Database.RLS)
	if err != nil {
		return nil, err
	}
	return g.engine.DryRun(ctx, sqlText, params, db.QueryOptions{
		MaxRows:     g.cfg.Guardrails.DefaultMaxRows,
		SessionVars: sessionVars,
	})
}

// LintSQL performs zero-DB-load static SQL safety and performance linting.
func (g *Gateway) LintSQL(sqlText string) guardrails.LintReport {
	return guardrails.LintSQL(sqlText, g.engine.Dialect())
}

// KVGet / KVSet / KVScan / KVDelete execute governed tenant-scoped Redis/Valkey operations in-process.
func (g *Gateway) KVGet(ctx context.Context, caller Caller, key string) (*kv.CommandResult, error) {
	return g.srv.KV().Get(ctx, caller.TenantID, key)
}
func (g *Gateway) KVSet(ctx context.Context, caller Caller, key, value string, ttlSeconds int, dryRun bool) (*kv.CommandResult, error) {
	return g.srv.KV().Set(ctx, caller.TenantID, key, value, ttlSeconds, dryRun, caller.ReadOnly)
}
func (g *Gateway) KVScan(ctx context.Context, caller Caller, pattern string, limit int) (*kv.ScanResult, error) {
	return g.srv.KV().Scan(ctx, caller.TenantID, pattern, limit)
}
func (g *Gateway) KVDelete(ctx context.Context, caller Caller, key string, dryRun bool) (*kv.CommandResult, error) {
	return g.srv.KV().Delete(ctx, caller.TenantID, key, dryRun, caller.ReadOnly)
}

// DocFind / DocInsert / DocUpdate / DocDelete execute governed tenant-scoped Document Store operations in-process.
func (g *Gateway) DocFind(ctx context.Context, caller Caller, req docstore.FindRequest) (*docstore.FindResult, error) {
	return g.srv.DocStore().Find(ctx, caller.TenantID, req)
}
func (g *Gateway) DocInsert(ctx context.Context, caller Caller, req docstore.WriteRequest) (*docstore.WriteResult, error) {
	return g.srv.DocStore().Insert(ctx, caller.TenantID, req, caller.ReadOnly)
}
func (g *Gateway) DocUpdate(ctx context.Context, caller Caller, req docstore.WriteRequest) (*docstore.WriteResult, error) {
	return g.srv.DocStore().Update(ctx, caller.TenantID, req, caller.ReadOnly)
}
func (g *Gateway) DocDelete(ctx context.Context, caller Caller, req docstore.WriteRequest) (*docstore.WriteResult, error) {
	return g.srv.DocStore().Delete(ctx, caller.TenantID, req, caller.ReadOnly)
}

// OLAPQuery executes a governed read-only ClickHouse / OLAP query in-process.
func (g *Gateway) OLAPQuery(ctx context.Context, caller Caller, req olap.QueryRequest) (*db.QueryResult, error) {
	return g.srv.OLAP().Query(ctx, caller.TenantID, req)
}

// MemoryPut / MemorySearch expose the tenant-isolated Agent Memory Bank directly in-process.
func (g *Gateway) MemoryPut(ctx context.Context, caller Caller, tier memory.Tier, content string, ttl time.Duration) (*memory.Entry, error) {
	return g.srv.Memory().Put(ctx, caller.TenantID, caller.Subject, tier, content, nil, ttl)
}
func (g *Gateway) MemorySearch(ctx context.Context, caller Caller, query string, topK int) ([]memory.Entry, error) {
	return g.srv.Memory().Search(ctx, caller.TenantID, caller.Subject, query, "", topK)
}

// FinOpsReport returns cost & cache-savings attribution buckets directly in-process.
func (g *Gateway) FinOpsReport(groupBy string) []finops.AttributionBucket {
	return g.srv.FinOps().Report(groupBy)
}

// RLSAudit inspects live multi-tenant tables for missing Row-Level Security policies.
func (g *Gateway) RLSAudit(ctx context.Context) (*schema.RLSAuditReport, error) {
	return schema.AuditRLSPosture(ctx, g.engine)
}

// DetectSchemaDrift compares current live schema & RLS posture against the stored golden baseline.
func (g *Gateway) DetectSchemaDrift(ctx context.Context) (*schema.DriftReport, error) {
	return g.srv.DriftDetector().Detect(ctx, g.engine)
}

// PolyglotJoin executes a governed read-only SQL query enriched with Redis/KV and/or DocStore lookups in one call.
func (g *Gateway) PolyglotJoin(ctx context.Context, caller Caller, req polyglot.JoinRequest) (*polyglot.JoinResult, error) {
	return g.srv.PolyglotJoiner().Execute(ctx, caller.toPrincipal(), req)
}

// SummarizeRows builds deterministic statistical summaries plus Vega-Lite v5 and Mermaid chart specs.
func (g *Gateway) SummarizeRows(rows []map[string]any, sampleSize int) *schema.AdaptiveSummary {
	return schema.SummarizeRows(rows, sampleSize)
}

// Dialect returns the active SQL dialect of the embedded gateway.
func (g *Gateway) Dialect() config.EngineKind { return g.engine.Dialect() }

// ListToolsDirect / CallToolDirect power pkg/adk without HTTP or CLI overhead.
func (g *Gateway) ListToolsDirect() []mcp.ToolDescriptor {
	return g.srv.MCPServer().ListToolsDirect()
}
func (g *Gateway) CallToolDirect(ctx context.Context, caller Caller, name string, args map[string]any) (any, string, bool) {
	return g.srv.MCPServer().CallToolDirect(ctx, caller.toPrincipal(), name, args)
}
