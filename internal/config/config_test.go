package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRejectsInsecureDevInProduction(t *testing.T) {
	cfg := Default()
	cfg.Database.Engine = EngineMock
	cfg.Environment = "production"
	cfg.Auth.AllowInsecureDev = true

	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "allow_insecure_dev") {
		t.Fatalf("expected production insecure dev error, got: %v", err)
	}
}

func TestValidateRejectsShortSigningSecret(t *testing.T) {
	cfg := Default()
	cfg.Database.Engine = EngineMock
	cfg.Auth.SigningKeys = []SigningKey{{KeyID: "k1", Secret: "too-short"}}

	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "at least 32") {
		t.Fatalf("expected short secret error, got: %v", err)
	}
}

func TestValidateInstanceFormat(t *testing.T) {
	cfg := Default()
	cfg.Database.Engine = EnginePostgres
	cfg.Database.Instance = "invalid-instance"
	cfg.Database.User = "app"
	cfg.Database.Database = "appdb"
	cfg.Auth.SigningKeys = []SigningKey{{KeyID: "k1", Secret: strings.Repeat("a", 32)}}

	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "project:region:instance") {
		t.Fatalf("expected instance format error, got: %v", err)
	}
}

func TestLoadYAMLAndEnvOverlay(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	content := `
environment: staging
server:
  addr: ":9090"
database:
  engine: mock
auth:
  signing_keys:
    - key_id: k1
      secret: "0123456789abcdef0123456789abcdef"
mcp:
  enabled: true
  tools:
    - name: active_users
      description: List active users
      sql: "SELECT * FROM users WHERE active = $1"
      read_only: true
`
	if err := os.WriteFile(yamlPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PORT", "8888")
	t.Setenv("CLOUDSQL_EDGE_MCP_READONLY_SQL", "true")

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Server.Addr != ":8888" {
		t.Fatalf("expected PORT env override :8888, got %s", cfg.Server.Addr)
	}
	if !cfg.MCP.EnableReadOnlySQL {
		t.Fatalf("expected MCP EnableReadOnlySQL=true from env")
	}
	if len(cfg.MCP.Tools) != 1 || cfg.MCP.Tools[0].Name != "active_users" {
		t.Fatalf("expected 1 MCP tool, got %+v", cfg.MCP.Tools)
	}
}

func TestSigningSecretEnvUpsertsYAMLKeyID(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	content := `
database:
  engine: mock
auth:
  signing_keys:
    - key_id: k1
      secret: "${CLOUDSQL_EDGE_SIGNING_SECRET}"
`
	if err := os.WriteFile(yamlPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOUDSQL_EDGE_SIGNING_SECRET", "0123456789abcdef0123456789abcdef")

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("expected upsert without duplicate key_id error, got: %v", err)
	}
	if len(cfg.Auth.SigningKeys) != 1 || cfg.Auth.SigningKeys[0].KeyID != "k1" {
		t.Fatalf("expected single k1 signing key, got %+v", cfg.Auth.SigningKeys)
	}
}
