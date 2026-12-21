package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// EngineKind identifies the database backend dialect.
type EngineKind string

const (
	EnginePostgres  EngineKind = "postgres"
	EngineMySQL     EngineKind = "mysql"
	EngineSQLServer EngineKind = "sqlserver"
	EngineMock      EngineKind = "mock" // Built-in offline/sandbox engine for local dev & agent testing.
)

// IPType configures how cloud-sql-go-connector dials Cloud SQL.
type IPType string

const (
	IPTypePublic  IPType = "public"
	IPTypePrivate IPType = "private"
	IPTypePSC     IPType = "psc"
)

// QueryExecMode controls PostgreSQL pgx query execution protocol (solves PgBouncer prepared-statement collisions).
type QueryExecMode string

const (
	ExecModeCacheStatement QueryExecMode = "cache_statement"
	ExecModeExec           QueryExecMode = "exec"
	ExecModeSimpleProtocol QueryExecMode = "simple_protocol"
)

// CloudProvider identifies the hosting cloud provider for IAM DB auth, backups, and secret rotation.
type CloudProvider string

const (
	ProviderGCP     CloudProvider = "gcp"
	ProviderAWS     CloudProvider = "aws"
	ProviderAzure   CloudProvider = "azure"
	ProviderGeneric CloudProvider = "generic"
)

// SharedStateConfig configures the cross-replica store for security state (JIT use counts & revocations,
// tripwire quarantines). "memory" is process-local and is rejected in production when JIT or tripwire is on.
type SharedStateConfig struct {
	Backend   string        `yaml:"backend"` // memory | redis
	Addr      string        `yaml:"addr"`
	Username  string        `yaml:"username"`
	Password  string        `yaml:"password"`
	DB        int           `yaml:"db"`
	TLS       bool          `yaml:"tls"`
	Timeout   time.Duration `yaml:"timeout"`
	KeyPrefix string        `yaml:"key_prefix"`
}

// Config is the root configuration for the cloudsql-edge gateway.
type Config struct {
	Environment  string                    `yaml:"environment"` // "production", "staging", "development"
	Server       ServerConfig              `yaml:"server"`
	SharedState  SharedStateConfig         `yaml:"shared_state"`
	Database     DatabaseConfig            `yaml:"database"`
	Databases    map[string]DatabaseConfig `yaml:"databases"` // Multi-instance / multi-cloud named routing map
	KV           KVConfig                  `yaml:"kv"`        // Governed Redis / Valkey / Memorystore / ElastiCache / Azure Cache
	DocStore     DocStoreConfig            `yaml:"docstore"`  // Governed Firestore / MongoDB-HTTP / Cosmos / Mock document store
	OLAP         OLAPConfig                `yaml:"olap"`      // Governed ClickHouse HTTP / Multi-cloud OLAP SQL
	Auth         AuthConfig                `yaml:"auth"`
	Guardrails   GuardrailCfg              `yaml:"guardrails"`
	Tx           TxConfig                  `yaml:"transactions"`
	WebSocket    WSConfig                  `yaml:"websocket"`
	Approvals    ApprovalsConfig           `yaml:"approvals"`
	Cache        CacheConfig               `yaml:"cache"`
	Vector       VectorConfig              `yaml:"vector"`
	MetricsLayer MetricsLayerConfig        `yaml:"metrics_layer"` // Verified Semantic Layer
	Sandbox      SandboxConfig             `yaml:"sandbox"`       // Ephemeral PITR Cloud SQL clones
	Realtime     RealtimeConfig            `yaml:"realtime"`      // Postgres LISTEN/NOTIFY SSE & CDC bridge
	REST         RESTConfig                `yaml:"rest"`          // Declarative Auto-REST CRUD
	GraphQL      GraphQLConfig             `yaml:"graphql"`       // Auto-generated GraphQL over allowlisted entities
	A2A          A2AConfig                 `yaml:"a2a"`           // Google Agent2Agent (A2A) protocol specialist agent
	Memory       MemoryConfig              `yaml:"memory"`        // Managed Agent Memory Bank & ADK Sessions
	CloudTasks   CloudTasksConfig          `yaml:"cloud_tasks"`   // Async durable job dispatcher (Cloud Tasks REST v2)
	Migrations   MigrationsConfig          `yaml:"migrations"`    // Backup-verified online DDL migration runner
	BigQuery     BigQueryFederatedConfig   `yaml:"bigquery"`      // Governed Cloud SQL <-> BigQuery federated bridge
	FinOps       FinOpsConfig              `yaml:"finops"`        // Agentic FinOps & chargeback attribution
	PGWire       PGWireConfig              `yaml:"pgwire"`        // Governed PostgreSQL v3 wire listener
	Tracing      TracingConfig             `yaml:"tracing"`       // OpenTelemetry tracing & OTLP exporter
	Audit        AuditConfig               `yaml:"audit"`
	MCP          MCPConfig                 `yaml:"mcp"`
	Logging      LoggingConfig             `yaml:"logging"`
}

// AuditConfig configures the immutable query audit ring buffer and optional JSONL / SIEM / BigQuery sinks.
type AuditConfig struct {
	Enabled       bool          `yaml:"enabled"`
	MaxEvents     int           `yaml:"max_events"`
	SinkPath      string        `yaml:"sink_path"`      // optional JSONL file path for Cloud Logging / SIEM
	WebhookURL    string        `yaml:"webhook_url"`    // optional HTTP SIEM collector endpoint
	BigQueryTable string        `yaml:"bigquery_table"` // optional "project.dataset.table" for batched BigQuery insertAll
	BatchSize     int           `yaml:"batch_size"`     // default: 50
	FlushInterval time.Duration `yaml:"flush_interval"` // default: 5s
}

// MetricsLayerConfig defines verified business KPIs so agents query consistent SQL definitions.
type MetricsLayerConfig struct {
	Enabled bool             `yaml:"enabled"`
	Metrics []SemanticMetric `yaml:"metrics"`
}

// SemanticMetric is a vetted KPI definition exposed via /v1/metrics-catalog and MCP.
type SemanticMetric struct {
	Name        string             `yaml:"name"`
	Description string             `yaml:"description"`
	SQL         string             `yaml:"sql"`
	Dimensions  []string           `yaml:"dimensions"`
	TimeGrain   string             `yaml:"default_time_grain"` // "day", "week", "month"
	MaxRows     int                `yaml:"max_rows"`
	Params      []MCPToolParamSpec `yaml:"params"`
}

// SandboxConfig configures ephemeral PITR Cloud SQL clone sandboxes for agent migration/backfill testing.
type SandboxConfig struct {
	Enabled        bool          `yaml:"enabled"`
	Project        string        `yaml:"project"`
	SourceInstance string        `yaml:"source_instance"`
	DefaultTTL     time.Duration `yaml:"default_ttl"`
	MaxTTL         time.Duration `yaml:"max_ttl"`
	MaxActive      int           `yaml:"max_active"`
	MockMode       bool          `yaml:"mock_mode"`
}

// RealtimeConfig configures SSE push streams and live Postgres LISTEN/NOTIFY + CDC + Eventarc fan-out.
type RealtimeConfig struct {
	Enabled           bool          `yaml:"enabled"`
	AllowedChannels   []string      `yaml:"allowed_channels"`
	MaxSubscribers    int           `yaml:"max_subscribers"`
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
	PostgresListen    bool          `yaml:"postgres_listen"`   // Bridge live Postgres LISTEN/NOTIFY into SSE/webhooks
	CDCWebhookURL     string        `yaml:"cdc_webhook_url"`   // Optional webhook receiving CDC/NOTIFY events
	PubSubEndpoint    string        `yaml:"pubsub_endpoint"`   // Optional Google Cloud Pub/Sub REST publish URL
	EventarcEndpoint  string        `yaml:"eventarc_endpoint"` // Optional Eventarc CloudEvents v1.0 HTTP sink
}

// A2AConfig configures the native Google Agent2Agent (A2A) protocol endpoint (/.well-known/agent.json & /a2a).
type A2AConfig struct {
	Enabled     bool   `yaml:"enabled"`
	AgentName   string `yaml:"agent_name"`
	Description string `yaml:"description"`
	ProviderOrg string `yaml:"provider_org"`
}

// MemoryConfig configures tenant-isolated Working/Episodic/Semantic Agent Memory Bank & ADK Sessions.
type MemoryConfig struct {
	Enabled             bool          `yaml:"enabled"`
	DefaultTTL          time.Duration `yaml:"default_ttl"`
	MaxEntriesPerTenant int           `yaml:"max_entries_per_tenant"`
	DecayLambdaPerHour  float64       `yaml:"decay_lambda_per_hour"`
	ScrubPoisoning      bool          `yaml:"scrub_poisoning"`
}

// CloudTasksConfig configures durable async SQL/agent job dispatch via Google Cloud Tasks REST v2.
type CloudTasksConfig struct {
	Enabled          bool   `yaml:"enabled"`
	Project          string `yaml:"project"`
	Location         string `yaml:"location"`
	Queue            string `yaml:"queue"`
	TargetBaseURL    string `yaml:"target_base_url"`
	ServiceAccount   string `yaml:"service_account"`
	EndpointOverride string `yaml:"endpoint_override"`
	MockMode         bool   `yaml:"mock_mode"`
}

// MigrationsConfig configures the backup-verified online schema migration runner across Cloud SQL, AWS RDS, and Azure.
type MigrationsConfig struct {
	Enabled             bool          `yaml:"enabled"`
	Provider            CloudProvider `yaml:"provider"` // gcp | aws | azure
	Project             string        `yaml:"project"`
	Instance            string        `yaml:"instance"`
	AWSRegion           string        `yaml:"aws_region"`
	AWSDBIdentifier     string        `yaml:"aws_db_identifier"`
	AzureSubscriptionID string        `yaml:"azure_subscription_id"`
	AzureResourceGroup  string        `yaml:"azure_resource_group"`
	AzureServerName     string        `yaml:"azure_server_name"`
	MaxBackupAge        time.Duration `yaml:"max_backup_age"`
	LockTimeout         time.Duration `yaml:"lock_timeout"`
	StmtTimeout         time.Duration `yaml:"statement_timeout"`
	RequirePITR         bool          `yaml:"require_pitr"`
	MockBackupMode      bool          `yaml:"mock_backup_mode"`
}

// KVConfig configures the governed Redis / Valkey / Memorystore / ElastiCache / Azure Cache data engine.
type KVConfig struct {
	Enabled               bool          `yaml:"enabled"`
	Backend               string        `yaml:"backend"` // "mock" | "redis" (RESP2 TCP/TLS)
	Addr                  string        `yaml:"addr"`
	Username              string        `yaml:"username"`
	Password              string        `yaml:"password"`
	DB                    int           `yaml:"db"`
	TLS                   bool          `yaml:"tls"`
	Timeout               time.Duration `yaml:"timeout"`
	TenantPrefixTemplate  string        `yaml:"tenant_prefix_template"`  // default: "tenant:${tenant}:"
	EnforceTenantPrefix   bool          `yaml:"enforce_tenant_prefix"`   // auto-prefix / reject cross-tenant keys
	ReadOnly              bool          `yaml:"read_only"`
	RequireApprovalWrites bool          `yaml:"require_approval_writes"` // 2-phase approval for SET/DEL/HSET
	MaxScanKeys           int           `yaml:"max_scan_keys"`
	AllowedCommands       []string      `yaml:"allowed_commands"`
}

// DocStoreConfig configures the governed Document Store engine (Firestore REST / MongoDB Data API / Cosmos / Mock).
type DocStoreConfig struct {
	Enabled             bool          `yaml:"enabled"`
	Backend             string        `yaml:"backend"` // "mock" | "firestore" | "http" (MongoDB Data API / Cosmos)
	Endpoint            string        `yaml:"endpoint"`
	Project             string        `yaml:"project"`
	Database            string        `yaml:"database"`
	APIKey              string        `yaml:"api_key"`
	BearerToken         string        `yaml:"bearer_token"`
	TenantField         string        `yaml:"tenant_field"` // mandatory server-side injected field (default: "tenant_id")
	EnforceTenantFilter bool          `yaml:"enforce_tenant_filter"`
	AllowedCollections    []string      `yaml:"allowed_collections"`
	ReadOnly              bool          `yaml:"read_only"`
	RequireApprovalWrites bool          `yaml:"require_approval_writes"` // 2-phase approval for update/delete
	MaxLimit              int           `yaml:"max_limit"`
	Timeout             time.Duration `yaml:"timeout"`
}

// OLAPConfig configures governed read-only ClickHouse HTTP / Multi-Cloud OLAP analytics.
type OLAPConfig struct {
	Enabled        bool          `yaml:"enabled"`
	Backend        string        `yaml:"backend"` // "mock" | "clickhouse"
	Endpoint       string        `yaml:"endpoint"`
	Database       string        `yaml:"database"`
	Username       string        `yaml:"username"`
	Password       string        `yaml:"password"`
	MaxBytesToRead int64         `yaml:"max_bytes_to_read"`
	MaxRows        int           `yaml:"max_rows"`
	Timeout        time.Duration `yaml:"timeout"`
}

// BigQueryFederatedConfig configures the governed read-only Cloud SQL <-> BigQuery federated query bridge.
type BigQueryFederatedConfig struct {
	Enabled          bool   `yaml:"enabled"`
	Project          string `yaml:"project"`
	Location         string `yaml:"location"`
	MaxBytesBilled   int64  `yaml:"max_bytes_billed"`
	EndpointOverride string `yaml:"endpoint_override"`
	MockMode         bool   `yaml:"mock_mode"`
}

// FinOpsConfig configures per-tenant / per-agent / per-workflow cost attribution & chargeback estimates.
type FinOpsConfig struct {
	Enabled            bool    `yaml:"enabled"`
	USDPerDBSecond     float64 `yaml:"usd_per_db_second"`
	USDPerMillionRows  float64 `yaml:"usd_per_million_rows"`
	USDPer1KEmbeddings float64 `yaml:"usd_per_1k_embeddings"`
}

// GraphQLConfig configures the opt-in auto-generated GraphQL endpoint over allowlisted REST entities.
type GraphQLConfig struct {
	Enabled             bool `yaml:"enabled"`
	MaxDepth            int  `yaml:"max_depth"`
	MaxComplexity       int  `yaml:"max_complexity"`
	EnableIntrospection bool `yaml:"enable_introspection"`
}

// PGWireConfig configures the optional governed PostgreSQL v3 wire listener (--pg-wire-listen).
type PGWireConfig struct {
	Enabled         bool   `yaml:"enabled"`
	Addr            string `yaml:"addr"`
	DefaultDatabase string `yaml:"default_database"`
	DefaultTenant   string `yaml:"default_tenant"`
}

// RESTEntityConfig exposes a single table via declarative Auto-REST CRUD with RLS enforcement.
type RESTEntityConfig struct {
	Name           string   `yaml:"name"`
	Table          string   `yaml:"table"`
	PrimaryKey     string   `yaml:"primary_key"`
	Columns        []string `yaml:"columns"`
	WritableFields []string `yaml:"writable_fields"`
	AllowMethods   []string `yaml:"allow_methods"`
	DefaultLimit   int      `yaml:"default_limit"`
	MaxLimit       int      `yaml:"max_limit"`
}

// RESTConfig configures the opt-in PostgREST/DAB-style Auto-REST CRUD layer.
type RESTConfig struct {
	Enabled  bool               `yaml:"enabled"`
	Entities []RESTEntityConfig `yaml:"entities"`
}

// TracingConfig configures OpenTelemetry distributed tracing and optional OTLP/HTTP export.
type TracingConfig struct {
	Enabled      bool              `yaml:"enabled"`
	ServiceName  string            `yaml:"service_name"`
	OTLPEndpoint string            `yaml:"otlp_endpoint"` // e.g. "https://otel.example.com/v1/traces" (or OTEL_EXPORTER_OTLP_ENDPOINT)
	OTLPHeaders  map[string]string `yaml:"otlp_headers"`
}

// ServerConfig controls HTTP listener, timeouts, CORS, studio, and body limits.
type ServerConfig struct {
	Addr             string        `yaml:"addr"`
	ReadTimeout      time.Duration `yaml:"read_timeout"`
	WriteTimeout     time.Duration `yaml:"write_timeout"`
	IdleTimeout      time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout  time.Duration `yaml:"shutdown_timeout"`
	MaxBodyBytes     int64         `yaml:"max_body_bytes"`
	AllowedOrigins   []string      `yaml:"allowed_origins"`
	EnableOpenAPI    bool          `yaml:"enable_openapi"`
	EnableLLMsTxt    bool          `yaml:"enable_llms_txt"`
	EnableSchemaAPI  bool          `yaml:"enable_schema_api"`
	EnableStudio     bool          `yaml:"enable_studio"` // Dev-only embedded browser studio (blocked in production)
	PublicBaseURL    string        `yaml:"public_base_url"`
	TrustProxyHeader bool          `yaml:"trust_proxy_headers"`
}

// RLSConfig injects verified JWT/OIDC claims into transaction-local Postgres session vars (SET LOCAL).
type RLSConfig struct {
	Enabled       bool              `yaml:"enabled"`
	RequireClaims []string          `yaml:"require_claims"` // e.g. ["tenant_id"]
	SessionVars   map[string]string `yaml:"session_vars"`   // e.g. {"app.current_tenant": "${claim.tenant_id}"}
}

// DatabaseConfig configures Cloud SQL (or direct DSN / mock) connectivity and pooling.
type DatabaseConfig struct {
	Engine               EngineKind    `yaml:"engine"`
	Provider             CloudProvider `yaml:"provider"` // gcp | aws | azure | generic
	Instance             string        `yaml:"instance"` // GCP project:region:instance
	Host                 string        `yaml:"host"`     // AWS RDS/Aurora or Azure Flexible Server hostname
	Port                 int           `yaml:"port"`     // Optional port (defaults: 5432 PG, 3306 MySQL, 1433 MSSQL)
	AWSRegion            string        `yaml:"aws_region"`
	AWSAccessKeyID       string        `yaml:"aws_access_key_id"`
	AWSSecretAccessKey   string        `yaml:"aws_secret_access_key"`
	AWSSessionToken      string        `yaml:"aws_session_token"`
	AzureTenantID        string        `yaml:"azure_tenant_id"`
	AzureClientID        string        `yaml:"azure_client_id"`
	AzureClientSecret    string        `yaml:"azure_client_secret"`
	AzureResource        string        `yaml:"azure_resource"`         // default ossrdbms-aad or database.windows.net
	ReadReplicaInstance  string        `yaml:"read_replica_instance"`  // optional single read replica
	ReadReplicaInstances []string      `yaml:"read_replica_instances"` // optional N-replica pool for lag-weighted routing
	Database             string        `yaml:"database"`
	User                 string        `yaml:"user"`
	Password             string        `yaml:"password"`
	IAMAuth              bool          `yaml:"iam_auth"`
	IPType               IPType        `yaml:"ip_type"`
	LazyRefresh          bool          `yaml:"lazy_refresh"` // recommended on Cloud Run
	DirectDSN            string        `yaml:"direct_dsn"`   // optional direct TCP DSN for local dev/CI
	ReadReplicaDSN       string        `yaml:"read_replica_dsn"`
	ReadReplicaDSNs      []string      `yaml:"read_replica_dsns"` // optional N-replica direct DSNs
	AutoReadSplit       bool          `yaml:"auto_read_split"`
	MaxReplicaLagMS     int64         `yaml:"max_replica_lag_ms"` // Fall back to primary if replica lag exceeds threshold
	RYOWWindow          time.Duration `yaml:"ryow_window"`        // Read-Your-Own-Writes primary stickiness window
	QueryExecMode       QueryExecMode `yaml:"query_exec_mode"`    // cache_statement | exec | simple_protocol
	RLS                 RLSConfig     `yaml:"rls"`
	MaxOpenConns        int32         `yaml:"max_open_conns"`
	MinIdleConns        int32         `yaml:"min_idle_conns"`
	MaxConnLifetime     time.Duration `yaml:"max_conn_lifetime"`
	MaxConnIdleTime     time.Duration `yaml:"max_conn_idle_time"`
	ConnectTimeout      time.Duration `yaml:"connect_timeout"`
	SSLMode             string        `yaml:"ssl_mode"`
}

// OAuth21Config configures MCP 2026 OAuth 2.1 Protected Resource Metadata (RFC 9728) & Resource Indicators (RFC 8707).
type OAuth21Config struct {
	Enabled                 bool     `yaml:"enabled"`
	ResourceURL             string   `yaml:"resource_url"` // Canonical RFC 8707 resource URI (defaults to server.public_base_url)
	AuthorizationServers    []string `yaml:"authorization_servers"`
	ScopesSupported         []string `yaml:"scopes_supported"`
	RequireResourceAudience bool     `yaml:"require_resource_audience"` // Strictly require JWT aud/resource == ResourceURL
}

// IAPConfig configures Google Cloud Identity-Aware Proxy (IAP) ES256 JWT verification -> automatic RLS.
type IAPConfig struct {
	Enabled         bool              `yaml:"enabled"`
	Audience        string            `yaml:"audience"` // e.g. /projects/<num>/global/backendServices/<id>
	AllowedDomains  []string          `yaml:"allowed_domains"`
	DefaultScopes   []string          `yaml:"default_scopes"`
	DefaultReadOnly bool              `yaml:"default_read_only"`
	JWKSURL         string            `yaml:"jwks_url"`
	ClaimMapping    map[string]string `yaml:"claim_mapping"`
}

// SecretRotationConfig configures zero-downtime secret rotation via GCP Secret Manager, AWS Secrets Manager, or Azure Key Vault.
type SecretRotationConfig struct {
	Enabled          bool          `yaml:"enabled"`
	Provider         CloudProvider `yaml:"provider"` // gcp (default) | aws | azure
	Project          string        `yaml:"project"`
	AWSRegion        string        `yaml:"aws_region"`
	AzureVaultURL    string        `yaml:"azure_vault_url"`
	SecretName       string        `yaml:"secret_name"`
	PollInterval     time.Duration `yaml:"poll_interval"`
	GraceWindow      time.Duration `yaml:"grace_window"`
	EndpointOverride string        `yaml:"endpoint_override"`
}

// JWKSProviderConfig configures generic OIDC/JWKS JWT verification (AWS Cognito, AWS ALB, Azure Entra ID, Auth0, Okta, GitHub Actions).
type JWKSProviderConfig struct {
	Name            string            `yaml:"name"`     // e.g. "aws-cognito", "azure-entra", "okta"
	Issuer          string            `yaml:"issuer"`   // Expected JWT iss claim
	Audience        string            `yaml:"audience"` // Expected JWT aud claim
	JWKSURL         string            `yaml:"jwks_url"` // HTTPS JWKS endpoint (RS256 & ES256 supported)
	AllowedDomains  []string          `yaml:"allowed_domains"`
	DefaultScopes   []string          `yaml:"default_scopes"`
	DefaultReadOnly bool              `yaml:"default_read_only"`
	ClaimMapping    map[string]string `yaml:"claim_mapping"` // e.g. {"tid": "tenant_id", "custom:tenant_id": "tenant_id"}
}

// JITConfig configures zero-trust ephemeral break-glass & single-use tokens (POST /v1/tokens/jit).
type JITConfig struct {
	Enabled         bool          `yaml:"enabled"`
	DefaultTTL      time.Duration `yaml:"default_ttl"`
	MaxTTL          time.Duration `yaml:"max_ttl"`
	RequireTicketID bool          `yaml:"require_ticket_id"`
}

// AuthConfig configures edge token signing, Google OIDC, IAP, multi-cloud JWKS, OAuth 2.1 metadata, secret rotation, JIT tokens, and static API keys.
type AuthConfig struct {
	AllowInsecureDev bool                 `yaml:"allow_insecure_dev"`
	Issuer           string               `yaml:"issuer"`
	SigningKeys      []SigningKey         `yaml:"signing_keys"`
	OIDC             OIDCConfig           `yaml:"oidc"`
	IAP              IAPConfig            `yaml:"iap"`
	JWKSProviders    []JWKSProviderConfig `yaml:"jwks_providers"`
	OAuth21          OAuth21Config        `yaml:"oauth21"`
	SecretRotation   SecretRotationConfig `yaml:"secret_rotation"`
	JIT              JITConfig            `yaml:"jit"`
	APIKeys          []StaticAPIKeyCfg    `yaml:"api_keys"`
}

// SigningKey holds an HMAC-SHA256 signing key identified by KeyID for zero-downtime key rotation.
type SigningKey struct {
	KeyID  string `yaml:"key_id" json:"key_id"`
	Secret string `yaml:"secret" json:"secret"`
}

// OIDCConfig configures Google Cloud IAM / OIDC identity token verification.
type OIDCConfig struct {
	Enabled         bool              `yaml:"enabled"`
	Audience        string            `yaml:"audience"`
	AllowedEmails   []string          `yaml:"allowed_emails"`
	AllowedDomains  []string          `yaml:"allowed_domains"`
	DefaultScopes   []string          `yaml:"default_scopes"`
	DefaultReadOnly bool              `yaml:"default_read_only"`
	ClaimMapping    map[string]string `yaml:"claim_mapping"` // map OIDC claim -> Principal.Attributes key
}

// StaticAPIKeyCfg defines a scoped static API key (prefer SHA256Hash in production).
type StaticAPIKeyCfg struct {
	Name        string            `yaml:"name"`
	Key         string            `yaml:"key"`         // plaintext (convenience for local/secret env)
	SHA256Hash  string            `yaml:"sha256_hash"` // hex-encoded SHA-256 of the raw key
	Scopes      []string          `yaml:"scopes"`
	ReadOnly    bool              `yaml:"read_only"`
	MaxRows     int               `yaml:"max_rows"`
	TimeoutMS   int               `yaml:"timeout_ms"`
	RateLimitPS      float64           `yaml:"rate_limit_rps"`
	Attributes       map[string]string `yaml:"attributes"`        // optional fixed tenant/role attributes for RLS
	AllowedDatabases []string          `yaml:"allowed_databases"` // optional multi-DB allowlist
}

// QuotaConfig enforces cumulative agent/tenant database work budgets beyond RPS.
type QuotaConfig struct {
	Enabled              bool    `yaml:"enabled"`
	MaxExplainCostPerMin float64 `yaml:"max_explain_cost_per_min"`
	MaxRowsPerHour       int64   `yaml:"max_rows_per_hour"`
}

// ABACRule defines a declarative policy-as-code access control or change-window rule.
type ABACRule struct {
	Name       string `yaml:"name"`
	Effect     string `yaml:"effect"` // "deny" | "require_approval"
	Expression string `yaml:"when"`   // e.g. `kind == "write" && attr.env == "prod" && (hour_utc < 9 || hour_utc > 17)`
	Message    string `yaml:"message"`
}

// CostGateConfig enforces pre-flight EXPLAIN cost and row-scan circuit breaking.
type CostGateConfig struct {
	Enabled               bool    `yaml:"enabled"`
	ApplyToMCP            bool    `yaml:"apply_to_mcp"`
	ApplyToHTTP           bool    `yaml:"apply_to_http"`
	MaxPlanCost           float64 `yaml:"max_plan_cost"`
	MaxPlanRows           int64   `yaml:"max_plan_rows"`
	BlockSeqScanAboveRows int64   `yaml:"block_seq_scan_above_rows"`
}

// BulkheadConfig enforces per-tenant and global in-flight query concurrency caps with 503 load shedding.
type BulkheadConfig struct {
	Enabled                bool `yaml:"enabled"`
	MaxConcurrentPerTenant int  `yaml:"max_concurrent_per_tenant"`
	MaxGlobalInFlight      int  `yaml:"max_global_inflight"`
	RetryAfterSeconds      int  `yaml:"retry_after_seconds"`
}

// PlanMonitorConfig snapshots baseline EXPLAIN plans per fingerprint and alerts on plan/cost regressions.
type PlanMonitorConfig struct {
	Enabled                 bool    `yaml:"enabled"`
	CostRegressionFactor    float64 `yaml:"cost_regression_factor"`     // Alert when cost > baseline * factor (default 2.5)
	AlertOnSeqScanRegress   bool    `yaml:"alert_on_seq_scan_regress"`  // Alert when index scan degrades to Seq Scan
}

// ColumnPolicy defines a column-level PII masking or denial rule, optionally conditional on principal/channel attributes (DDM).
type ColumnPolicy struct {
	Column string `yaml:"column"` // e.g. "password_hash", "users.ssn", "*.api_secret"
	Action string `yaml:"action"` // "deny" | "mask" | "hash"
	When   string `yaml:"when"`   // Optional ABAC expression (e.g. "attr.role != 'billing_admin'")
}

// DLPConfig configures optional Google Cloud DLP (Sensitive Data Protection) REST v2 de-identification.
type DLPConfig struct {
	Enabled          bool     `yaml:"enabled"`
	Project          string   `yaml:"project"`
	InfoTypes        []string `yaml:"info_types"`
	EndpointOverride string   `yaml:"endpoint_override"`
	BearerToken      string   `yaml:"bearer_token"`
}

// PIIConfig configures middleware PII redaction, column policies, Cloud DLP adapter, and prompt-injection fencing.
type PIIConfig struct {
	Enabled        bool           `yaml:"enabled"`
	ApplyToHTTP    bool           `yaml:"apply_to_http"`
	ApplyToMCP     bool           `yaml:"apply_to_mcp"`
	ScrubPatterns  bool           `yaml:"scrub_patterns"`   // scrub SSNs, credit cards, JWTs, cloud keys
	FenceMCPOutput bool           `yaml:"fence_mcp_output"` // wrap MCP data in <untrusted_database_rows>
	HashSalt       string         `yaml:"hash_salt"`
	DLP            DLPConfig      `yaml:"dlp"`
	Columns        []ColumnPolicy `yaml:"columns"`
}

// TripwireConfig configures the Behavioral Anomaly & Data-Exfiltration Agent Firewall.
type TripwireConfig struct {
	Enabled             bool          `yaml:"enabled"`
	Window              time.Duration `yaml:"window"`                // sliding window (default: 60s)
	MaxGuardrailDenials int           `yaml:"max_guardrail_denials"` // trip after N blocked calls in window (default: 3)
	MaxPIIRedactions    int           `yaml:"max_pii_redactions"`    // trip after N redacted PII cells in window (default: 250)
	MaxRowsExtracted    int64         `yaml:"max_rows_extracted"`    // trip after N rows extracted in window (default: 50000)
	Action              string        `yaml:"action"`                // "quarantine" (403) | "downgrade_readonly"
	QuarantineTTL       time.Duration `yaml:"quarantine_ttl"`        // default: 15m
	AlertWebhookURL     string        `yaml:"alert_webhook_url"`
}

// GuardrailCfg enforces query safety, row bounds, cost gates, PII policies, behavioral tripwire, and rate limits.
type GuardrailCfg struct {
	DefaultMaxRows      int            `yaml:"default_max_rows"`
	HardMaxRows         int            `yaml:"hard_max_rows"`
	DefaultQueryTimeout time.Duration  `yaml:"default_query_timeout"`
	MaxQueryTimeout     time.Duration  `yaml:"max_query_timeout"`
	MaxBatchStatements  int            `yaml:"max_batch_statements"`
	ReadOnlyGlobal      bool           `yaml:"read_only_global"`
	AllowMultiStatement bool           `yaml:"allow_multi_statement"`
	RateLimitRPS        float64        `yaml:"rate_limit_rps"`
	RateLimitBurst        int            `yaml:"rate_limit_burst"`
	BlockDDL              bool           `yaml:"block_ddl"`
	BlockUnfilteredWrites bool           `yaml:"block_unfiltered_writes"` // Reject UPDATE/DELETE missing WHERE clause
	CostGate              CostGateConfig    `yaml:"cost_gate"`
	PII                   PIIConfig         `yaml:"pii"`
	Quota                 QuotaConfig       `yaml:"quota"`        // Cumulative DB cost & row-scan budgets
	ABACRules             []ABACRule        `yaml:"abac_rules"`   // Policy-as-code & change windows
	Bulkhead              BulkheadConfig    `yaml:"bulkhead"`     // Per-tenant concurrency bulkheads & load shedding
	PlanMonitor           PlanMonitorConfig `yaml:"plan_monitor"` // Baseline EXPLAIN plan drift monitor
	Tripwire              TripwireConfig    `yaml:"tripwire"`     // Behavioral anomaly & exfiltration agent firewall
}

// TxConfig configures interactive HTTP transactions.
type TxConfig struct {
	Enabled     bool          `yaml:"enabled"`
	MaxActive   int           `yaml:"max_active"`
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	MaxLifetime time.Duration `yaml:"max_lifetime"`
}

// WSConfig configures the authenticated WebSocket-to-Cloud-SQL wire tunnel.
type WSConfig struct {
	Enabled     bool          `yaml:"enabled"`
	MaxActive   int           `yaml:"max_active"`
	IdleTimeout time.Duration `yaml:"idle_timeout"`
}

// ApprovalsConfig configures 2-phase human-in-the-loop approvals for agent mutations.
type ApprovalsConfig struct {
	Enabled            bool          `yaml:"enabled"`
	Backend            string        `yaml:"backend"`              // "memory" (default for mock/dev) | "database" (multi-replica Cloud SQL)
	TableName          string        `yaml:"table_name"`           // default: "_cloudsql_edge_approvals"
	RequireSignedToken bool          `yaml:"require_signed_token"` // verify HMAC-SHA256 approval_token on approve
	SigningSecret      string        `yaml:"signing_secret"`       // optional override; defaults to first auth.signing_keys secret
	TTL                time.Duration `yaml:"ttl"`
	MaxPending         int           `yaml:"max_pending"`
	WebhookURL         string        `yaml:"webhook_url"`
}

// SemanticCacheConfig configures tenant-isolated vector cosine-similarity caching for repeat agent RAG queries.
type SemanticCacheConfig struct {
	Enabled       bool          `yaml:"enabled"`
	MinSimilarity float64       `yaml:"min_similarity"`
	MaxEntries    int           `yaml:"max_entries"`
	TTL           time.Duration `yaml:"ttl"`
}

// CacheConfig configures the regional SWR read-through query cache with optional Redis/Memorystore & semantic cache.
type CacheConfig struct {
	Enabled       bool                `yaml:"enabled"`
	Backend       string              `yaml:"backend"` // "memory" (default) | "redis"
	RedisAddr     string              `yaml:"redis_addr"`
	RedisPassword string              `yaml:"redis_password"`
	RedisDB       int                 `yaml:"redis_db"`
	MaxEntries    int                 `yaml:"max_entries"`
	DefaultTTL    time.Duration       `yaml:"default_ttl"`
	DefaultSWR    time.Duration       `yaml:"default_swr"`
	Semantic      SemanticCacheConfig `yaml:"semantic"`
}

// VectorCollectionConfig defines an RLS-aware pgvector + optional FTS hybrid collection.
type VectorCollectionConfig struct {
	Name            string   `yaml:"name"`
	Table           string   `yaml:"table"`            // e.g. "public.documents"
	IDColumn        string   `yaml:"id_column"`        // default: "id"
	ContentColumn   string   `yaml:"content_column"`   // default: "content"
	EmbeddingColumn string   `yaml:"embedding_column"` // default: "embedding"
	MetadataColumns []string `yaml:"metadata_columns"` // safe allowlisted columns to return/filter
	FTSColumn       string   `yaml:"fts_column"`       // optional tsvector column for hybrid RRF search
	Dimensions      int      `yaml:"dimensions"`       // optional expected embedding dimension check
}

// EmbedderConfig configures server-side text embedding for 1-call text-to-hybrid-RAG.
type EmbedderConfig struct {
	Provider string `yaml:"provider"` // "" (disabled) | "gemini" | "mock"
	APIKey   string `yaml:"api_key"`
	Model    string `yaml:"model"` // default: "text-embedding-004"
	Endpoint string `yaml:"endpoint"`
}

// VectorConfig configures multi-tenant pgvector hybrid search collections.
type VectorConfig struct {
	Enabled     bool                     `yaml:"enabled"`
	DefaultTopK int                      `yaml:"default_top_k"`
	MaxTopK     int                      `yaml:"max_top_k"`
	Embedder    EmbedderConfig           `yaml:"embedder"`
	Collections []VectorCollectionConfig `yaml:"collections"`
}

// MCPConfig configures the native Model Context Protocol (MCP) endpoint (/mcp).
type MCPConfig struct {
	Enabled            bool          `yaml:"enabled"`
	ServerName         string        `yaml:"server_name"`
	EnableSchemaTools  bool          `yaml:"enable_schema_tools"`
	EnableReadOnlySQL  bool          `yaml:"enable_readonly_sql"`
	EnableExplainTool  bool          `yaml:"enable_explain_tool"`
	EnableDryRunTool   bool          `yaml:"enable_dry_run_tool"`
	EnableAdvisorTools bool          `yaml:"enable_advisor_tools"`
	EnableVectorTool   bool          `yaml:"enable_vector_tool"`
	CompactOutput      bool          `yaml:"compact_output"`     // compact tabular Markdown for 50%+ token savings
	MaxResponseBytes   int           `yaml:"max_response_bytes"` // hard token/byte cap for MCP text payloads
	DefaultMaxRows     int           `yaml:"default_max_rows"`
	Tools              []MCPToolSpec `yaml:"tools"`
}

// MCPToolSpec defines a declarative, parameterized read-only (or approval-gated write) agent tool.
type MCPToolSpec struct {
	Name            string             `yaml:"name"`
	Description     string             `yaml:"description"`
	SQL             string             `yaml:"sql"`
	PreImageSQL     string             `yaml:"pre_image_sql"` // optional SELECT to capture pre-change snapshot for 1-click revert
	RevertSQL       string             `yaml:"revert_sql"`    // optional compensating SQL template for POST /v1/approvals/{id}/revert
	ReadOnly        bool               `yaml:"read_only"`
	RequireApproval bool               `yaml:"require_approval"` // 2-phase dry-run + human approval before commit
	MaxRows         int                `yaml:"max_rows"`
	Params          []MCPToolParamSpec `yaml:"params"`
}

// MCPToolParamSpec describes an ordered bind parameter ($1..$N or ?) mapped to a named JSON arg or verified JWT claim.
type MCPToolParamSpec struct {
	Name        string `yaml:"name"`
	Type        string `yaml:"type"` // "string", "integer", "number", "boolean"
	Description string `yaml:"description"`
	Required    bool   `yaml:"required"`
	Default     any    `yaml:"default"`
	Source      string `yaml:"source"` // optional authenticated param: "claim.sub", "claim.tenant_id", etc.
}

// LoggingConfig configures structured JSON/text logging.
type LoggingConfig struct {
	Level  string `yaml:"level"`  // debug, info, warn, error
	Format string `yaml:"format"` // json, text
}

// Default returns a secure, Cloud Run-ready baseline configuration.
func Default() Config {
	return Config{
		Environment: "production",
		Server: ServerConfig{
			Addr:            ":8080",
			ReadTimeout:     30 * time.Second,
			WriteTimeout:    65 * time.Second,
			IdleTimeout:     120 * time.Second,
			ShutdownTimeout: 15 * time.Second,
			MaxBodyBytes:    4 << 20, // 4 MiB
			EnableOpenAPI:   true,
			EnableLLMsTxt:   true,
			EnableSchemaAPI: true,
			EnableStudio:    false,
		},
		Database: DatabaseConfig{
			Engine:          EnginePostgres,
			IAMAuth:         true,
			IPType:          IPTypePrivate,
			LazyRefresh:     true, // Optimal for Cloud Run CPU throttling
			AutoReadSplit:   true,
			MaxReplicaLagMS: 5000,
			RYOWWindow:      5 * time.Second,
			QueryExecMode:   ExecModeExec, // Pool-safe default (no PgBouncer prepared-statement collisions)
			MaxOpenConns:    20,
			MinIdleConns:    2,
			MaxConnLifetime: 30 * time.Minute,
			MaxConnIdleTime: 5 * time.Minute,
			ConnectTimeout:  10 * time.Second,
			SSLMode:         "disable", // Cloud SQL connector handles mTLS 1.3 outside Postgres TLS
		},
		Auth: AuthConfig{
			Issuer: "cloudsql-edge",
			OIDC: OIDCConfig{
				DefaultScopes:   []string{"query:read", "query:write", "tx", "mcp"},
				DefaultReadOnly: false,
			},
			JIT: JITConfig{
				Enabled:    false, // requires shared_state.backend=redis in production
				DefaultTTL: 5 * time.Minute,
				MaxTTL:     1 * time.Hour,
			},
		},
		Guardrails: GuardrailCfg{
			DefaultMaxRows:      1000,
			HardMaxRows:         10000,
			DefaultQueryTimeout: 15 * time.Second,
			MaxQueryTimeout:     60 * time.Second,
			MaxBatchStatements:  50,
			ReadOnlyGlobal:      false,
			AllowMultiStatement: false,
			RateLimitRPS:        100,
			RateLimitBurst:        200,
			BlockDDL:              true,
			BlockUnfilteredWrites: true,
			CostGate: CostGateConfig{
				Enabled:               false,
				ApplyToMCP:            true,
				ApplyToHTTP:           false,
				MaxPlanCost:           50000,
				MaxPlanRows:           100000,
				BlockSeqScanAboveRows: 50000,
			},
			PII: PIIConfig{
				Enabled:        false,
				ApplyToHTTP:    false,
				ApplyToMCP:     true,
				ScrubPatterns:  true,
				FenceMCPOutput: true,
			},
		},
		Tx: TxConfig{
			Enabled:     true,
			MaxActive:   64,
			IdleTimeout: 30 * time.Second,
			MaxLifetime: 5 * time.Minute,
		},
		WebSocket: WSConfig{
			Enabled:     true,
			MaxActive:   128,
			IdleTimeout: 5 * time.Minute,
		},
		Approvals: ApprovalsConfig{
			Enabled:            true,
			Backend:            "memory",
			TableName:          "_cloudsql_edge_approvals",
			RequireSignedToken: false,
			TTL:                15 * time.Minute,
			MaxPending:         256,
		},
		Cache: CacheConfig{
			Enabled:    true,
			Backend:    "memory",
			MaxEntries: 2048,
			DefaultTTL: 10 * time.Second,
			DefaultSWR: 60 * time.Second,
		},
		Vector: VectorConfig{
			Enabled:     true,
			DefaultTopK: 10,
			MaxTopK:     100,
		},
		MetricsLayer: MetricsLayerConfig{
			Enabled: true,
		},
		Sandbox: SandboxConfig{
			Enabled:    false,
			DefaultTTL: 30 * time.Minute,
			MaxTTL:     4 * time.Hour,
			MaxActive:  5,
		},
		Realtime: RealtimeConfig{
			Enabled:           true,
			MaxSubscribers:    256,
			HeartbeatInterval: 20 * time.Second,
		},
		REST: RESTConfig{
			Enabled: false,
		},
		KV: KVConfig{
			Enabled:              false,
			Backend:              "mock",
			Timeout:              3 * time.Second,
			TenantPrefixTemplate: "tenant:${tenant}:",
			EnforceTenantPrefix:  true,
			MaxScanKeys:          100,
		},
		DocStore: DocStoreConfig{
			Enabled:             false,
			Backend:             "mock",
			TenantField:         "tenant_id",
			EnforceTenantFilter: true,
			MaxLimit:            100,
			Timeout:             10 * time.Second,
		},
		OLAP: OLAPConfig{
			Enabled:        false,
			Backend:        "mock",
			MaxBytesToRead: 1 << 30, // 1 GiB default safety cap
			MaxRows:        1000,
			Timeout:        30 * time.Second,
		},
		Tracing: TracingConfig{
			Enabled:     true,
			ServiceName: "cloudsql-edge",
		},
		Audit: AuditConfig{
			Enabled:   true,
			MaxEvents: 2000,
		},
		MCP: MCPConfig{
			Enabled:            true,
			ServerName:         "cloudsql-edge",
			EnableSchemaTools:  true,
			EnableReadOnlySQL:  false, // Least-privilege default; opt-in via config/env
			EnableExplainTool:  true,
			EnableDryRunTool:   true,
			EnableAdvisorTools: true,
			EnableVectorTool:   true,
			CompactOutput:      true,
			MaxResponseBytes:   16384,
			DefaultMaxRows:     200,
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
	}
}

// Load reads defaults, overlays an optional YAML file, then overlays environment variables.
func Load(path string) (Config, error) {
	cfg := Default()

	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config %q: %w", path, err)
		}
		expanded := os.ExpandEnv(string(raw))
		dec := yaml.NewDecoder(strings.NewReader(expanded))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	applyEnv(&cfg)

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) {
	if v := os.Getenv("PORT"); v != "" {
		if !strings.Contains(v, ":") {
			cfg.Server.Addr = ":" + v
		} else {
			cfg.Server.Addr = v
		}
	}
	if v := os.Getenv("CLOUDSQL_EDGE_ADDR"); v != "" {
		cfg.Server.Addr = v
	}
	if v := os.Getenv("CLOUDSQL_EDGE_ENV"); v != "" {
		cfg.Environment = strings.ToLower(strings.TrimSpace(v))
	}
	if v := os.Getenv("CLOUDSQL_EDGE_PUBLIC_URL"); v != "" {
		cfg.Server.PublicBaseURL = strings.TrimRight(v, "/")
	}
	if v := os.Getenv("CLOUDSQL_EDGE_ALLOWED_ORIGINS"); v != "" {
		cfg.Server.AllowedOrigins = splitCSV(v)
	}
	if v, ok := envBool("CLOUDSQL_EDGE_ENABLE_STUDIO"); ok {
		cfg.Server.EnableStudio = v
	}

	// Database env vars (aligned with README + Cloud Run conventions)
	if v := os.Getenv("CLOUDSQL_ENGINE"); v != "" {
		cfg.Database.Engine = EngineKind(strings.ToLower(strings.TrimSpace(v)))
	}
	if v := os.Getenv("CLOUDSQL_INSTANCE"); v != "" {
		cfg.Database.Instance = strings.TrimSpace(v)
	}
	if v := os.Getenv("CLOUDSQL_READ_REPLICA_INSTANCE"); v != "" {
		cfg.Database.ReadReplicaInstance = strings.TrimSpace(v)
	}
	if v := os.Getenv("CLOUDSQL_DATABASE"); v != "" {
		cfg.Database.Database = strings.TrimSpace(v)
	}
	if v := os.Getenv("CLOUDSQL_USER"); v != "" {
		cfg.Database.User = strings.TrimSpace(v)
	}
	if v := os.Getenv("CLOUDSQL_PASSWORD"); v != "" {
		cfg.Database.Password = v
	}
	if v, ok := envBool("CLOUDSQL_IAM_AUTH"); ok {
		cfg.Database.IAMAuth = v
	}
	if v := os.Getenv("CLOUDSQL_IP_TYPE"); v != "" {
		cfg.Database.IPType = IPType(strings.ToLower(strings.TrimSpace(v)))
	}
	if v, ok := envBool("CLOUDSQL_LAZY_REFRESH"); ok {
		cfg.Database.LazyRefresh = v
	}
	if v := os.Getenv("CLOUDSQL_DIRECT_DSN"); v != "" {
		cfg.Database.DirectDSN = v
	}
	if v := os.Getenv("CLOUDSQL_READ_REPLICA_DSN"); v != "" {
		cfg.Database.ReadReplicaDSN = v
	}
	if v := os.Getenv("CLOUDSQL_QUERY_EXEC_MODE"); v != "" {
		cfg.Database.QueryExecMode = QueryExecMode(strings.ToLower(strings.TrimSpace(v)))
	}
	if v, ok := envInt("CLOUDSQL_MAX_OPEN_CONNS"); ok {
		cfg.Database.MaxOpenConns = int32(v)
	}

	// Auth env vars
	if v := os.Getenv("CLOUDSQL_EDGE_SIGNING_SECRET"); v != "" {
		kid := os.Getenv("CLOUDSQL_EDGE_SIGNING_KEY_ID")
		if kid == "" {
			kid = "k1"
		}
		replaced := false
		for i := range cfg.Auth.SigningKeys {
			if cfg.Auth.SigningKeys[i].KeyID == kid {
				cfg.Auth.SigningKeys[i].Secret = v
				replaced = true
				break
			}
		}
		if !replaced {
			cfg.Auth.SigningKeys = append([]SigningKey{{KeyID: kid, Secret: v}}, cfg.Auth.SigningKeys...)
		}
	}
	if v := os.Getenv("CLOUDSQL_EDGE_API_KEY"); v != "" {
		cfg.Auth.APIKeys = append(cfg.Auth.APIKeys, StaticAPIKeyCfg{
			Name:   "env-default",
			Key:    v,
			Scopes: []string{"query:read", "query:write", "tx", "ws", "mcp"},
		})
	}
	if v, ok := envBool("CLOUDSQL_EDGE_OIDC_ENABLED"); ok {
		cfg.Auth.OIDC.Enabled = v
	}
	if v := os.Getenv("CLOUDSQL_EDGE_OIDC_AUDIENCE"); v != "" {
		cfg.Auth.OIDC.Audience = v
	}
	if v := os.Getenv("CLOUDSQL_EDGE_OIDC_ALLOWED_EMAILS"); v != "" {
		cfg.Auth.OIDC.AllowedEmails = splitCSV(v)
	}
	if v := os.Getenv("CLOUDSQL_EDGE_OIDC_ALLOWED_DOMAINS"); v != "" {
		cfg.Auth.OIDC.AllowedDomains = splitCSV(v)
	}
	if v, ok := envBool("CLOUDSQL_EDGE_ALLOW_INSECURE_DEV"); ok {
		cfg.Auth.AllowInsecureDev = v
	}

	// Guardrails & MCP env vars
	if v, ok := envBool("CLOUDSQL_EDGE_READ_ONLY"); ok {
		cfg.Guardrails.ReadOnlyGlobal = v
	}
	if v, ok := envBool("CLOUDSQL_EDGE_BLOCK_DDL"); ok {
		cfg.Guardrails.BlockDDL = v
	}
	if v, ok := envBool("CLOUDSQL_EDGE_COST_GATE"); ok {
		cfg.Guardrails.CostGate.Enabled = v
	}
	if v, ok := envBool("CLOUDSQL_EDGE_PII_REDACTION"); ok {
		cfg.Guardrails.PII.Enabled = v
	}
	if v, ok := envInt("CLOUDSQL_EDGE_DEFAULT_MAX_ROWS"); ok {
		cfg.Guardrails.DefaultMaxRows = v
	}
	if v, ok := envInt("CLOUDSQL_EDGE_HARD_MAX_ROWS"); ok {
		cfg.Guardrails.HardMaxRows = v
	}
	if v, ok := envBool("CLOUDSQL_EDGE_MCP_ENABLED"); ok {
		cfg.MCP.Enabled = v
	}
	if v, ok := envBool("CLOUDSQL_EDGE_MCP_READONLY_SQL"); ok {
		cfg.MCP.EnableReadOnlySQL = v
	}

	// Observability & PGWire env vars
	if v := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"); v != "" && cfg.Tracing.OTLPEndpoint == "" {
		cfg.Tracing.OTLPEndpoint = strings.TrimSpace(v)
	}
	if v := os.Getenv("CLOUDSQL_EDGE_PGWIRE_ADDR"); v != "" {
		cfg.PGWire.Enabled = true
		cfg.PGWire.Addr = strings.TrimSpace(v)
	}

	// Logging
	if v := os.Getenv("CLOUDSQL_EDGE_LOG_LEVEL"); v != "" {
		cfg.Logging.Level = strings.ToLower(strings.TrimSpace(v))
	}
	if v := os.Getenv("CLOUDSQL_EDGE_LOG_FORMAT"); v != "" {
		cfg.Logging.Format = strings.ToLower(strings.TrimSpace(v))
	}
}

// Validate checks configuration invariants and returns all actionable issues.
func (c Config) Validate() error {
	var errs []error

	switch c.Database.Engine {
	case EnginePostgres, EngineMySQL, EngineSQLServer, EngineMock:
	default:
		errs = append(errs, fmt.Errorf("database.engine must be postgres, mysql, sqlserver, or mock (got %q)", c.Database.Engine))
	}

	switch c.Database.QueryExecMode {
	case "", ExecModeCacheStatement, ExecModeExec, ExecModeSimpleProtocol:
	default:
		errs = append(errs, fmt.Errorf("database.query_exec_mode must be cache_statement, exec, or simple_protocol (got %q)", c.Database.QueryExecMode))
	}

	if c.Server.EnableStudio && c.Environment == "production" {
		errs = append(errs, errors.New("server.enable_studio cannot be enabled when environment=production"))
	}

	if c.Database.Engine != EngineMock {
		isCloudHost := (c.Database.Provider == ProviderAWS || c.Database.Provider == ProviderAzure) && c.Database.Host != ""
		if c.Database.DirectDSN == "" && !isCloudHost {
			if c.Database.Instance == "" {
				errs = append(errs, errors.New("database.instance (project:region:instance), database.host (aws/azure), or database.direct_dsn is required"))
			} else if len(strings.Split(c.Database.Instance, ":")) != 3 {
				errs = append(errs, fmt.Errorf("database.instance must use format project:region:instance (got %q)", c.Database.Instance))
			}
			if c.Database.User == "" {
				errs = append(errs, errors.New("database.user is required when using Cloud SQL connector"))
			}
			if c.Database.Database == "" {
				errs = append(errs, errors.New("database.database is required when using Cloud SQL connector"))
			}
			if !c.Database.IAMAuth && c.Database.Password == "" {
				errs = append(errs, errors.New("database.password is required when database.iam_auth is false"))
			}
		}
		if isCloudHost {
			if c.Database.User == "" {
				errs = append(errs, errors.New("database.user is required for aws/azure host connectivity"))
			}
			if c.Database.Database == "" {
				errs = append(errs, errors.New("database.database is required for aws/azure host connectivity"))
			}
			if c.Database.Provider == ProviderAWS && c.Database.IAMAuth && c.Database.AWSRegion == "" {
				errs = append(errs, errors.New("database.aws_region is required when database.provider=aws and iam_auth=true"))
			}
		}
		switch c.Database.IPType {
		case IPTypePublic, IPTypePrivate, IPTypePSC:
		default:
			errs = append(errs, fmt.Errorf("database.ip_type must be public, private, or psc (got %q)", c.Database.IPType))
		}
	}

	// RLS session var validation (prevent invalid Postgres setting names)
	if c.Database.RLS.Enabled {
		for k := range c.Database.RLS.SessionVars {
			if !isValidSessionVarName(k) {
				errs = append(errs, fmt.Errorf("invalid database.rls.session_vars key %q (must match [a-zA-Z0-9_.]+)", k))
			}
		}
	}

	// Auth invariants
	hasAuthMethod := len(c.Auth.SigningKeys) > 0 || len(c.Auth.APIKeys) > 0 || c.Auth.OIDC.Enabled || c.Auth.IAP.Enabled || len(c.Auth.JWKSProviders) > 0
	if c.Auth.AllowInsecureDev && c.Environment == "production" {
		errs = append(errs, errors.New("auth.allow_insecure_dev cannot be enabled when environment=production"))
	}
	if !hasAuthMethod && !c.Auth.AllowInsecureDev {
		errs = append(errs, errors.New("at least one auth method (signing_keys, api_keys, or oidc) must be configured unless auth.allow_insecure_dev=true in non-production"))
	}
	seenKIDs := make(map[string]struct{}, len(c.Auth.SigningKeys))
	for i, k := range c.Auth.SigningKeys {
		if k.KeyID == "" {
			errs = append(errs, fmt.Errorf("auth.signing_keys[%d].key_id is required", i))
		}
		if len(k.Secret) < 32 {
			errs = append(errs, fmt.Errorf("auth.signing_keys[%d].secret must be at least 32 characters for HMAC-SHA256 security", i))
		}
		if _, dup := seenKIDs[k.KeyID]; dup {
			errs = append(errs, fmt.Errorf("duplicate auth.signing_keys key_id %q", k.KeyID))
		}
		seenKIDs[k.KeyID] = struct{}{}
	}
	if c.Auth.OIDC.Enabled && c.Auth.OIDC.Audience == "" {
		errs = append(errs, errors.New("auth.oidc.audience is required when auth.oidc.enabled=true"))
	}

	// Cross-replica security state: single-use JIT tokens and tripwire quarantines are meaningless
	// if each replica keeps its own in-memory counters.
	ssBackend := strings.ToLower(strings.TrimSpace(c.SharedState.Backend))
	switch ssBackend {
	case "", "memory", "redis", "valkey", "memorystore":
	default:
		errs = append(errs, fmt.Errorf("shared_state.backend must be memory or redis (got %q)", c.SharedState.Backend))
	}
	if ssBackend != "" && ssBackend != "memory" && strings.TrimSpace(c.SharedState.Addr) == "" {
		errs = append(errs, errors.New("shared_state.addr is required when shared_state.backend=redis"))
	}
	if c.Environment == "production" && (ssBackend == "" || ssBackend == "memory") {
		if c.Auth.JIT.Enabled {
			errs = append(errs, errors.New("auth.jit.enabled requires shared_state.backend=redis in production (in-memory use counts are per-replica, so max_uses cannot be enforced)"))
		}
		if c.Guardrails.Tripwire.Enabled {
			errs = append(errs, errors.New("guardrails.tripwire.enabled requires shared_state.backend=redis in production (in-memory quarantines are per-replica)"))
		}
	}

	// Guardrails invariants
	if c.Guardrails.DefaultMaxRows <= 0 {
		errs = append(errs, errors.New("guardrails.default_max_rows must be > 0"))
	}
	if c.Guardrails.HardMaxRows < c.Guardrails.DefaultMaxRows {
		errs = append(errs, errors.New("guardrails.hard_max_rows must be >= guardrails.default_max_rows"))
	}
	if c.Guardrails.DefaultQueryTimeout <= 0 || c.Guardrails.MaxQueryTimeout < c.Guardrails.DefaultQueryTimeout {
		errs = append(errs, errors.New("guardrails query timeouts must be positive and max_query_timeout >= default_query_timeout"))
	}
	if c.Guardrails.MaxBatchStatements <= 0 {
		errs = append(errs, errors.New("guardrails.max_batch_statements must be > 0"))
	}
	for i, col := range c.Guardrails.PII.Columns {
		switch strings.ToLower(col.Action) {
		case "deny", "mask", "hash", "allow", "none":
		default:
			errs = append(errs, fmt.Errorf("guardrails.pii.columns[%d].action must be deny, mask, hash, allow, or none (got %q)", i, col.Action))
		}
	}

	// Approvals validation
	switch strings.ToLower(strings.TrimSpace(c.Approvals.Backend)) {
	case "", "memory", "database":
	default:
		errs = append(errs, fmt.Errorf("approvals.backend must be memory or database (got %q)", c.Approvals.Backend))
	}
	if c.Approvals.TableName != "" && !isSafeSQLIdentifier(c.Approvals.TableName) {
		errs = append(errs, fmt.Errorf("approvals.table_name %q is not a valid SQL identifier", c.Approvals.TableName))
	}

	// Vector collections validation
	seenCols := make(map[string]struct{}, len(c.Vector.Collections))
	for i, vc := range c.Vector.Collections {
		if strings.TrimSpace(vc.Name) == "" {
			errs = append(errs, fmt.Errorf("vector.collections[%d].name is required", i))
		}
		if !isSafeSQLIdentifier(vc.Table) {
			errs = append(errs, fmt.Errorf("vector.collections[%d].table %q is not a valid SQL identifier", i, vc.Table))
		}
		if _, dup := seenCols[vc.Name]; dup {
			errs = append(errs, fmt.Errorf("duplicate vector collection %q", vc.Name))
		}
		seenCols[vc.Name] = struct{}{}
	}

	// MCP declarative tools validation
	seenTools := make(map[string]struct{}, len(c.MCP.Tools))
	for i, t := range c.MCP.Tools {
		if strings.TrimSpace(t.Name) == "" {
			errs = append(errs, fmt.Errorf("mcp.tools[%d].name is required", i))
		}
		if strings.TrimSpace(t.SQL) == "" {
			errs = append(errs, fmt.Errorf("mcp.tools[%d].sql is required", i))
		}
		if _, dup := seenTools[t.Name]; dup {
			errs = append(errs, fmt.Errorf("duplicate mcp tool name %q", t.Name))
		}
		seenTools[t.Name] = struct{}{}
	}

	return errors.Join(errs...)
}

func isValidSessionVarName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func isSafeSQLIdentifier(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func envBool(key string) (bool, bool) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return false, false
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return false, false
	}
	return b, true
}

func envInt(key string) (int, bool) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, false
	}
	return n, true
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
