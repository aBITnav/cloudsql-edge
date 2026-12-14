package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunGateCleanAndDangerousSQL(t *testing.T) {
	dir := t.TempDir()
	cleanFile := filepath.Join(dir, "001_clean.sql")
	dirtyFile := filepath.Join(dir, "002_dangerous.sql")

	if err := os.WriteFile(cleanFile, []byte("SELECT id, email FROM users WHERE id = $1 LIMIT 10;"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dirtyFile, []byte("DELETE FROM users;"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := runGate([]string{"--files", cleanFile, "--dialect", "postgres", "--fail-on", "error", "--json"}); err != nil {
		t.Fatalf("expected clean SQL to pass gate, got: %v", err)
	}

	err := runGate([]string{"--files", dirtyFile, "--dialect", "postgres", "--fail-on", "error", "--markdown"})
	if err == nil || !strings.Contains(err.Error(), "SQL regression gate failed") {
		t.Fatalf("expected dangerous SQL to fail gate, got: %v", err)
	}
}
