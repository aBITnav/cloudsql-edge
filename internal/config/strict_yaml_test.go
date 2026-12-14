package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadRejectsUnknownYAMLFields(t *testing.T) {
	dir := t.TempDir()
	badPath := filepath.Join(dir, "bad.yaml")
	content := `
environment: development
database:
  engine: mock
auth:
  allow_insecure_dev: true
audit:
  unknown_typo_field: 123
`
	if err := os.WriteFile(badPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(badPath)
	if err == nil || !strings.Contains(err.Error(), "unknown_typo_field") {
		t.Fatalf("expected strict YAML decode error for unknown field, got: %v", err)
	}
}
