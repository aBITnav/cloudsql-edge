package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/gcp"
	"github.com/aBITnav/cloudsql-edge/internal/httpapi"
	"github.com/aBITnav/cloudsql-edge/internal/multicloud"
	"github.com/aBITnav/cloudsql-edge/internal/observability"
	"github.com/aBITnav/cloudsql-edge/internal/pgwire"
	"github.com/aBITnav/cloudsql-edge/internal/version"
)

type kvFlag map[string]string

func (k kvFlag) String() string {
	var parts []string
	for key, val := range k {
		parts = append(parts, key+"="+val)
	}
	return strings.Join(parts, ",")
}

func (k kvFlag) Set(val string) error {
	parts := strings.SplitN(val, "=", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
		return fmt.Errorf("expected key=value, got %q", val)
	}
	k[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "cloudsql-edge: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return runServe(nil)
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:])
	case "token":
		return runToken(args[1:])
	case "codegen":
		return runCodegen(args[1:])
	case "init":
		return runInit(args[1:])
	case "gate":
		return runGate(args[1:])
	case "eval":
		return runEval(args[1:])
	case "migrate":
		return runMigrate(args[1:])
	case "seed":
		return runSeed(args[1:])
	case "rls-audit":
		return runRLSAudit(args[1:])
	case "validate-config":
		return runValidateConfig(args[1:])
	case "version", "--version", "-v":
		b, _ := json.MarshalIndent(version.Current(), "", "  ")
		fmt.Println(string(b))
		return nil
	case "help", "--help", "-h":
		printUsage()
		return nil
	default:
		if strings.HasPrefix(args[0], "-") {
			return runServe(args)
		}
		return fmt.Errorf("unknown subcommand %q (run 'cloudsql-edge help')", args[0])
	}
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", os.Getenv("CLOUDSQL_EDGE_CONFIG"), "Path to cloudsql-edge YAML config file")
	addrOverride := fs.String("addr", "", "Override HTTP listen address (e.g. :8080)")
	engineOverride := fs.String("engine", "", "Override database engine (postgres, mysql, sqlserver, mock)")
	insecureDev := fs.Bool("allow-insecure-dev", false, "Allow unauthenticated local dev access (non-production only)")
	enableStudio := fs.Bool("studio", false, "Enable embedded /studio browser UI (non-production only)")
	pgWireListen := fs.String("pg-wire-listen", "", "Optional governed PostgreSQL v3 wire listener address (e.g. :5432)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		if *engineOverride != "" || *insecureDev {
			cfg = config.Default()
			if *engineOverride != "" {
				cfg.Database.Engine = config.EngineKind(*engineOverride)
			}
			if *insecureDev {
				cfg.Environment = "development"
				cfg.Auth.AllowInsecureDev = true
			}
			if *enableStudio {
				cfg.Environment = "development"
				cfg.Server.EnableStudio = true
			}
			if *addrOverride != "" {
				cfg.Server.Addr = *addrOverride
			}
			if *pgWireListen != "" {
				cfg.PGWire.Enabled = true
				cfg.PGWire.Addr = *pgWireListen
			}
			if vErr := cfg.Validate(); vErr != nil {
				return vErr
			}
		} else {
			return err
		}
	} else {
		if *addrOverride != "" {
			cfg.Server.Addr = *addrOverride
		}
		if *engineOverride != "" {
			cfg.Database.Engine = config.EngineKind(*engineOverride)
		}
		if *insecureDev {
			cfg.Environment = "development"
			cfg.Auth.AllowInsecureDev = true
		}
		if *enableStudio {
			cfg.Server.EnableStudio = true
		}
		if *pgWireListen != "" {
			cfg.PGWire.Enabled = true
			cfg.PGWire.Addr = *pgWireListen
		}
		if err := cfg.Validate(); err != nil {
			return err
		}
	}

	logger := newLogger(cfg.Logging)
	if cfg.Auth.AllowInsecureDev {
		logger.Warn("INSECURE DEV MODE ENABLED: unauthenticated requests are permitted (never use in production)")
	}
	var shutdownTracing func(context.Context) error
	if cfg.Tracing.Enabled {
		shutdownTracing = observability.InitTracingWithConfig(cfg.Tracing, nil)
	}

	authenticator, err := auth.NewAuthenticator(cfg.Auth, nil)
	if err != nil {
		return fmt.Errorf("init authenticator: %w", err)
	}

	rootCtx := context.Background()
	router, err := db.OpenAll(rootCtx, cfg)
	if err != nil {
		return fmt.Errorf("init database router: %w", err)
	}
	defer func() { _ = router.Close() }()
	engine, _ := router.Resolve("default")

	apiServer := httpapi.NewServerWithRouter(cfg, router, authenticator, logger)

	// Optional zero-downtime Multi-Cloud Secret Rotation watcher (GCP Secret Manager, AWS Secrets Manager, or Azure Key Vault)
	if cfg.Auth.SecretRotation.Enabled {
		switch cfg.Auth.SecretRotation.Provider {
		case config.ProviderAWS, config.ProviderAzure:
			mcWatcher := multicloud.NewCloudSecretWatcher(cfg.Auth.SecretRotation, authenticator, nil)
			mcWatcher.Start()
			defer mcWatcher.Stop()
		default:
			gcpWatcher := gcp.NewSecretManagerWatcher(cfg.Auth.SecretRotation, authenticator, os.Getenv("CLOUDSQL_EDGE_GCP_TOKEN"), nil)
			gcpWatcher.Start()
			defer gcpWatcher.Stop()
		}
	}

	// Zero-downtime SIGHUP config signing-key hot-reload
	if *cfgPath != "" {
		hupCh := make(chan os.Signal, 1)
		signal.Notify(hupCh, syscall.SIGHUP)
		go func() {
			for range hupCh {
				if reloaded, rErr := config.Load(*cfgPath); rErr == nil && len(reloaded.Auth.SigningKeys) > 0 {
					if swapErr := authenticator.SwapSigningKeys(reloaded.Auth.SigningKeys); swapErr == nil {
						logger.Info("hot-reloaded signing keys via SIGHUP", "keys", len(reloaded.Auth.SigningKeys))
					}
				}
			}
		}()
	}

	// Optional governed PostgreSQL v3 wire listener (--pg-wire-listen / pgwire.enabled)
	pgWireCtx, cancelPGWire := context.WithCancel(rootCtx)
	defer cancelPGWire()
	if cfg.PGWire.Enabled && strings.TrimSpace(cfg.PGWire.Addr) != "" {
		wireSrv := pgwire.NewServer(cfg, router, authenticator, apiServer.Redactor(), apiServer.Quota(), apiServer.AuditLog(), logger)
		go func() {
			if err := wireSrv.ListenAndServe(pgWireCtx, cfg.PGWire.Addr); err != nil {
				logger.Error("pgwire listener error", "error", err)
			}
		}()
	}

	httpSrv := &http.Server{
		Addr:              cfg.Server.Addr,
		Handler:           apiServer.Handler(),
		ReadTimeout:       cfg.Server.ReadTimeout,
		WriteTimeout:      cfg.Server.WriteTimeout,
		IdleTimeout:       cfg.Server.IdleTimeout,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("cloudsql-edge listening",
			"addr", cfg.Server.Addr,
			"dialect", engine.Dialect(),
			"version", version.Version,
			"mcp_enabled", cfg.MCP.Enabled,
			"rls_enabled", cfg.Database.RLS.Enabled,
			"cost_gate", cfg.Guardrails.CostGate.Enabled,
			"pii_redaction", cfg.Guardrails.PII.Enabled,
			"studio_enabled", cfg.Server.EnableStudio && cfg.Environment != "production",
		)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return err
	case sig := <-sigCh:
		logger.Info("shutdown signal received", "signal", sig.String())
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer cancel()
	cancelPGWire()
	if err := httpSrv.Shutdown(shutCtx); err != nil {
		logger.Error("http shutdown error", "error", err)
	}
	apiServer.Close(shutCtx)
	if shutdownTracing != nil {
		_ = shutdownTracing(shutCtx)
	}
	logger.Info("cloudsql-edge stopped cleanly")
	return nil
}

func runToken(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cloudsql-edge token <mint|verify> [flags]")
	}
	switch args[0] {
	case "mint":
		fs := flag.NewFlagSet("token mint", flag.ContinueOnError)
		secret := fs.String("secret", os.Getenv("CLOUDSQL_EDGE_SIGNING_SECRET"), "HMAC-SHA256 signing secret (>=32 chars)")
		kid := fs.String("kid", "k1", "Signing key ID")
		issuer := fs.String("issuer", "cloudsql-edge", "Token issuer (iss)")
		audience := fs.String("aud", "", "Optional RFC 8707 resource indicator / audience URI (aud)")
		sub := fs.String("sub", "edge-worker", "Subject identifier (sub)")
		scopesCSV := fs.String("scopes", "query:read,query:write,tx,mcp", "Comma-separated scopes")
		ttl := fs.Duration("ttl", 24*time.Hour, "Token lifetime (e.g. 1h, 24h, 720h)")
		readOnly := fs.Bool("read-only", false, "Restrict token to read-only SQL")
		maxRows := fs.Int("max-rows", 0, "Optional per-token max rows cap")
		timeoutMS := fs.Int("timeout-ms", 0, "Optional per-token statement timeout cap in ms")
		allowedDBsCSV := fs.String("allowed-db", "", "Optional comma-separated database profile allowlist (e.g. default,analytics)")
		asJSON := fs.Bool("json", false, "Print structured JSON output")
		attrs := make(kvFlag)
		fs.Var(attrs, "attr", "Repeatable signed RLS/auth claim attribute (e.g. --attr tenant_id=acme)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if len(*secret) < 32 {
			return errors.New("--secret (or CLOUDSQL_EDGE_SIGNING_SECRET) must be at least 32 characters")
		}
		a, err := auth.NewAuthenticator(config.AuthConfig{
			Issuer:      *issuer,
			SigningKeys: []config.SigningKey{{KeyID: *kid, Secret: *secret}},
		}, nil)
		if err != nil {
			return err
		}
		var scopes []string
		for _, s := range strings.Split(*scopesCSV, ",") {
			if t := strings.TrimSpace(s); t != "" {
				scopes = append(scopes, t)
			}
		}
		var allowedDBs []string
		for _, d := range strings.Split(*allowedDBsCSV, ",") {
			if t := strings.TrimSpace(d); t != "" {
				allowedDBs = append(allowedDBs, t)
			}
		}
		now := time.Now().UTC()
		claims := auth.Claims{
			Issuer:           *issuer,
			Subject:          *sub,
			Audience:         *audience,
			IssuedAt:         now.Unix(),
			ExpiresAt:        now.Add(*ttl).Unix(),
			Scopes:           scopes,
			ReadOnly:         *readOnly,
			MaxRows:          *maxRows,
			TimeoutMS:        *timeoutMS,
			Attributes:       map[string]string(attrs),
			AllowedDatabases: allowedDBs,
		}
		tok, err := a.MintToken(*kid, claims)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(map[string]any{
				"token":      tok,
				"sub":        claims.Subject,
				"kid":        *kid,
				"scopes":     claims.Scopes,
				"read_only":         claims.ReadOnly,
				"attrs":             claims.Attributes,
				"allowed_databases": claims.AllowedDatabases,
				"expires_at":        time.Unix(claims.ExpiresAt, 0).UTC().Format(time.RFC3339),
			}, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		fmt.Println(tok)
		return nil

	case "verify":
		fs := flag.NewFlagSet("token verify", flag.ContinueOnError)
		secret := fs.String("secret", os.Getenv("CLOUDSQL_EDGE_SIGNING_SECRET"), "HMAC-SHA256 signing secret")
		kid := fs.String("kid", "k1", "Signing key ID")
		token := fs.String("token", "", "Token string to verify")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *token == "" && fs.NArg() > 0 {
			*token = fs.Arg(0)
		}
		a, err := auth.NewAuthenticator(config.AuthConfig{
			SigningKeys: []config.SigningKey{{KeyID: *kid, Secret: *secret}},
		}, nil)
		if err != nil {
			return err
		}
		p, err := a.AuthenticateToken(context.Background(), *token)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(p, "", "  ")
		fmt.Println(string(b))
		return nil

	default:
		return fmt.Errorf("unknown token subcommand %q (expected mint or verify)", args[0])
	}
}

func runValidateConfig(args []string) error {
	fs := flag.NewFlagSet("validate-config", flag.ContinueOnError)
	cfgPath := fs.String("config", os.Getenv("CLOUDSQL_EDGE_CONFIG"), "Path to cloudsql-edge YAML config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	fmt.Printf("OK: configuration valid (env=%s engine=%s addr=%s rls=%v cost_gate=%v pii=%v mcp=%v)\n",
		cfg.Environment, cfg.Database.Engine, cfg.Server.Addr, cfg.Database.RLS.Enabled, cfg.Guardrails.CostGate.Enabled, cfg.Guardrails.PII.Enabled, cfg.MCP.Enabled)
	return nil
}

func newLogger(cfg config.LoggingConfig) *slog.Logger {
	var level slog.Level
	switch strings.ToLower(cfg.Level) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: level}
	if strings.ToLower(cfg.Format) == "text" {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}

func printUsage() {
	fmt.Print(`cloudsql-edge — Enterprise Serverless HTTP Data API & Agentic MCP Control Plane for Google Cloud SQL

Usage:
  cloudsql-edge serve [--config path] [--addr :8080] [--engine postgres|mysql|sqlserver|mock] [--pg-wire-listen :5432] [--allow-insecure-dev] [--studio]
  cloudsql-edge token mint --secret <32+ chars> --sub <name> [--aud <resource-url>] [--scopes ...] [--attr tenant_id=acme] [--allowed-db default,analytics] [--read-only] [--ttl 24h] [--json]
  cloudsql-edge token verify --secret <32+ chars> --token <jwt>
  cloudsql-edge codegen [--config <yaml>] [--from-live] [--engine mock] [--lang ts|drizzle|python|openapi] [--out path]
  cloudsql-edge init --client <antigravity|cursor|claude|gemini-cli> --url <gateway-url> [--secret <32+ chars>] [--out-dir .]
  cloudsql-edge gate --files <glob> [--dialect postgres|mysql|sqlserver] [--baseline plans.json] [--fail-on error|warn] [--markdown]
  cloudsql-edge eval --suite <evals.yaml> [--config <yaml>] [--json|--markdown]
  cloudsql-edge migrate --files <glob> [--verify-backup] [--take-backup] [--lock-timeout 3s] [--dry-run]
  cloudsql-edge seed [--engine mock] [--rows 10] [--seed 42] [--out seed.sql]
  cloudsql-edge validate-config --config <path>
  cloudsql-edge version
`)
}
