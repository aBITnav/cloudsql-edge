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
	"github.com/aBITnav/cloudsql-edge/internal/httpapi"
	"github.com/aBITnav/cloudsql-edge/internal/version"
)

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
	engineOverride := fs.String("engine", "", "Override database engine (postgres, mysql, mock)")
	insecureDev := fs.Bool("allow-insecure-dev", false, "Allow unauthenticated local dev access (non-production only)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		// Allow flag overrides when CLI flags flip engine=mock or allow-insecure-dev for quick local startup.
		if *engineOverride != "" || *insecureDev {
			cfg = config.Default()
			if *engineOverride != "" {
				cfg.Database.Engine = config.EngineKind(*engineOverride)
			}
			if *insecureDev {
				cfg.Environment = "development"
				cfg.Auth.AllowInsecureDev = true
			}
			if *addrOverride != "" {
				cfg.Server.Addr = *addrOverride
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
		if err := cfg.Validate(); err != nil {
			return err
		}
	}

	logger := newLogger(cfg.Logging)
	if cfg.Auth.AllowInsecureDev {
		logger.Warn("INSECURE DEV MODE ENABLED: unauthenticated requests are permitted (never use in production)")
	}

	authenticator, err := auth.NewAuthenticator(cfg.Auth, nil)
	if err != nil {
		return fmt.Errorf("init authenticator: %w", err)
	}

	rootCtx := context.Background()
	engine, err := db.Open(rootCtx, cfg.Database)
	if err != nil {
		return fmt.Errorf("init database engine: %w", err)
	}
	defer func() { _ = engine.Close() }()

	apiServer := httpapi.NewServer(cfg, engine, authenticator, logger)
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
			"tx_enabled", cfg.Tx.Enabled,
			"ws_enabled", cfg.WebSocket.Enabled,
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
	if err := httpSrv.Shutdown(shutCtx); err != nil {
		logger.Error("http shutdown error", "error", err)
	}
	apiServer.Close(shutCtx)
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
		sub := fs.String("sub", "edge-worker", "Subject identifier (sub)")
		scopesCSV := fs.String("scopes", "query:read,query:write,tx,mcp", "Comma-separated scopes")
		ttl := fs.Duration("ttl", 24*time.Hour, "Token lifetime (e.g. 1h, 24h, 720h)")
		readOnly := fs.Bool("read-only", false, "Restrict token to read-only SQL")
		maxRows := fs.Int("max-rows", 0, "Optional per-token max rows cap")
		timeoutMS := fs.Int("timeout-ms", 0, "Optional per-token statement timeout cap in ms")
		asJSON := fs.Bool("json", false, "Print structured JSON output")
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
		now := time.Now().UTC()
		claims := auth.Claims{
			Issuer:    *issuer,
			Subject:   *sub,
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(*ttl).Unix(),
			Scopes:    scopes,
			ReadOnly:  *readOnly,
			MaxRows:   *maxRows,
			TimeoutMS: *timeoutMS,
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
				"read_only":  claims.ReadOnly,
				"expires_at": time.Unix(claims.ExpiresAt, 0).UTC().Format(time.RFC3339),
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
	fmt.Printf("OK: configuration valid (env=%s engine=%s addr=%s mcp=%v tx=%v ws=%v)\n",
		cfg.Environment, cfg.Database.Engine, cfg.Server.Addr, cfg.MCP.Enabled, cfg.Tx.Enabled, cfg.WebSocket.Enabled)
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
	fmt.Print(`cloudsql-edge — Enterprise Serverless HTTP Data API & MCP Gateway for Google Cloud SQL

Usage:
  cloudsql-edge serve [--config path] [--addr :8080] [--engine postgres|mysql|mock] [--allow-insecure-dev]
  cloudsql-edge token mint --secret <32+ chars> --sub <name> [--scopes query:read,query:write,tx,mcp] [--read-only] [--ttl 24h] [--json]
  cloudsql-edge token verify --secret <32+ chars> --token <jwt>
  cloudsql-edge validate-config --config <path>
  cloudsql-edge version
`)
}
