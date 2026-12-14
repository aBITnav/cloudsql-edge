package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// EngineKind identifies the database backend dialect.
type EngineKind string

const (
	EnginePostgres EngineKind = "postgres"
	EngineMySQL    EngineKind = "mysql"
	EngineMock     EngineKind = "mock" // Built-in offline/sandbox engine for local dev & agent testing.
)

// IPType configures how cloud-sql-go-connector dials Cloud SQL.
type IPType string

const (
	IPTypePublic  IPType = "public"
	IPTypePrivate IPType = "private"
	IPTypePSC     IPType = "psc"
)

// Config is the root configuration for the cloudsql-edge gateway.
type Config struct {
	Environment string         `yaml:"environment"` // "production", "staging", "development"
	Server      ServerConfig   `yaml:"server"`
	Database    DatabaseConfig `yaml:"database"`
	Auth        AuthConfig     `yaml:"auth"`
	Guardrails  GuardrailCfg   `yaml:"guardrails"`
	Tx          TxConfig       `yaml:"transactions"`
	WebSocket   WSConfig       `yaml:"websocket"`
	MCP         MCPConfig      `yaml:"mcp"`
	Logging     LoggingConfig  `yaml:"logging"`
}

// ServerConfig controls HTTP listener, timeouts, CORS, and body limits.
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
	PublicBaseURL    string        `yaml:"public_base_url"`
	TrustProxyHeader bool          `yaml:"trust_proxy_headers"`
}

// DatabaseConfig configures Cloud SQL (or direct DSN / mock) connectivity and pooling.
type DatabaseConfig struct {
	Engine              EngineKind    `yaml:"engine"`
	Instance            string        `yaml:"instance"`              // project:region:instance
	ReadReplicaInstance string        `yaml:"read_replica_instance"` // optional read replica
	Database            string        `yaml:"database"`
	User                string        `yaml:"user"`
	Password            string        `yaml:"password"`
	IAMAuth             bool          `yaml:"iam_auth"`
	IPType              IPType        `yaml:"ip_type"`
	LazyRefresh         bool          `yaml:"lazy_refresh"` // recommended on Cloud Run
	DirectDSN           string        `yaml:"direct_dsn"`   // optional direct TCP DSN for local dev/CI
	ReadReplicaDSN      string        `yaml:"read_replica_dsn"`
	AutoReadSplit       bool          `yaml:"auto_read_split"`
	MaxOpenConns        int32         `yaml:"max_open_conns"`
	MinIdleConns        int32         `yaml:"min_idle_conns"`
	MaxConnLifetime     time.Duration `yaml:"max_conn_lifetime"`
	MaxConnIdleTime     time.Duration `yaml:"max_conn_idle_time"`
	ConnectTimeout      time.Duration `yaml:"connect_timeout"`
	SSLMode             string        `yaml:"ssl_mode"`
}

// AuthConfig configures edge token signing, Google OIDC, and static API keys.
type AuthConfig struct {
	AllowInsecureDev bool              `yaml:"allow_insecure_dev"`
	Issuer           string            `yaml:"issuer"`
	SigningKeys      []SigningKey      `yaml:"signing_keys"`
	OIDC             OIDCConfig        `yaml:"oidc"`
	APIKeys          []StaticAPIKeyCfg `yaml:"api_keys"`
}

// SigningKey holds an HMAC-SHA256 signing key identified by KeyID for zero-downtime key rotation.
type SigningKey struct {
	KeyID  string `yaml:"key_id"`
	Secret string `yaml:"secret"`
}

// OIDCConfig configures Google Cloud IAM / OIDC identity token verification.
type OIDCConfig struct {
	Enabled         bool     `yaml:"enabled"`
	Audience        string   `yaml:"audience"`
	AllowedEmails   []string `yaml:"allowed_emails"`
	AllowedDomains  []string `yaml:"allowed_domains"`
	DefaultScopes   []string `yaml:"default_scopes"`
	DefaultReadOnly bool     `yaml:"default_read_only"`
}

// StaticAPIKeyCfg defines a scoped static API key (prefer SHA256Hash in production).
type StaticAPIKeyCfg struct {
	Name        string   `yaml:"name"`
	Key         string   `yaml:"key"`         // plaintext (convenience for local/secret env)
	SHA256Hash  string   `yaml:"sha256_hash"` // hex-encoded SHA-256 of the raw key
	Scopes      []string `yaml:"scopes"`
	ReadOnly    bool     `yaml:"read_only"`
	MaxRows     int      `yaml:"max_rows"`
	TimeoutMS   int      `yaml:"timeout_ms"`
	RateLimitPS float64  `yaml:"rate_limit_rps"`
}

// GuardrailCfg enforces query safety, row bounds, statement timeouts, and rate limits.
type GuardrailCfg struct {
	DefaultMaxRows      int           `yaml:"default_max_rows"`
	HardMaxRows         int           `yaml:"hard_max_rows"`
	DefaultQueryTimeout time.Duration `yaml:"default_query_timeout"`
	MaxQueryTimeout     time.Duration `yaml:"max_query_timeout"`
	MaxBatchStatements  int           `yaml:"max_batch_statements"`
	ReadOnlyGlobal      bool          `yaml:"read_only_global"`
	AllowMultiStatement bool          `yaml:"allow_multi_statement"`
	RateLimitRPS        float64       `yaml:"rate_limit_rps"`
	RateLimitBurst      int           `yaml:"rate_limit_burst"`
	BlockDDL            bool          `yaml:"block_ddl"`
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

// MCPConfig configures the native Model Context Protocol (MCP) endpoint (/mcp).
type MCPConfig struct {
	Enabled            bool          `yaml:"enabled"`
	ServerName         string        `yaml:"server_name"`
	EnableSchemaTools  bool          `yaml:"enable_schema_tools"`
	EnableReadOnlySQL  bool          `yaml:"enable_readonly_sql"`
	EnableExplainTool  bool          `yaml:"enable_explain_tool"`
	DefaultMaxRows     int           `yaml:"default_max_rows"`
	Tools              []MCPToolSpec `yaml:"tools"`
}

// MCPToolSpec defines a declarative, parameterized read-only (or explicitly write-scoped) agent tool.
type MCPToolSpec struct {
	Name        string             `yaml:"name"`
	Description string             `yaml:"description"`
	SQL         string             `yaml:"sql"`
	ReadOnly    bool               `yaml:"read_only"`
	MaxRows     int                `yaml:"max_rows"`
	Params      []MCPToolParamSpec `yaml:"params"`
}

// MCPToolParamSpec describes an ordered bind parameter ($1..$N or ?) mapped to a named JSON argument.
type MCPToolParamSpec struct {
	Name        string `yaml:"name"`
	Type        string `yaml:"type"` // "string", "integer", "number", "boolean"
	Description string `yaml:"description"`
	Required    bool   `yaml:"required"`
	Default     any    `yaml:"default"`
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
		},
		Database: DatabaseConfig{
			Engine:          EnginePostgres,
			IAMAuth:         true,
			IPType:          IPTypePrivate,
			LazyRefresh:     true, // Optimal for Cloud Run CPU throttling
			AutoReadSplit:   true,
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
			RateLimitBurst:      200,
			BlockDDL:            true,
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
		MCP: MCPConfig{
			Enabled:           true,
			ServerName:        "cloudsql-edge",
			EnableSchemaTools: true,
			EnableReadOnlySQL: false, // Least-privilege default; opt-in via config/env
			EnableExplainTool: true,
			DefaultMaxRows:    200,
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
		if err := yaml.Unmarshal([]byte(expanded), &cfg); err != nil {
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
	case EnginePostgres, EngineMySQL, EngineMock:
	default:
		errs = append(errs, fmt.Errorf("database.engine must be postgres, mysql, or mock (got %q)", c.Database.Engine))
	}

	if c.Database.Engine != EngineMock {
		if c.Database.DirectDSN == "" {
			if c.Database.Instance == "" {
				errs = append(errs, errors.New("database.instance (project:region:instance) or database.direct_dsn is required"))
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
		switch c.Database.IPType {
		case IPTypePublic, IPTypePrivate, IPTypePSC:
		default:
			errs = append(errs, fmt.Errorf("database.ip_type must be public, private, or psc (got %q)", c.Database.IPType))
		}
	}

	// Auth invariants
	hasAuthMethod := len(c.Auth.SigningKeys) > 0 || len(c.Auth.APIKeys) > 0 || c.Auth.OIDC.Enabled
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
