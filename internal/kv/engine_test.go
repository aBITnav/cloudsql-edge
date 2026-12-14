package kv

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

func TestKVTenantIsolationGuardrailsAndPIIRedaction(t *testing.T) {
	redactor := guardrails.NewRedactor(config.PIIConfig{Enabled: true, ScrubPatterns: true})
	eng := NewEngine(config.KVConfig{
		Enabled:              true,
		Backend:              "mock",
		TenantPrefixTemplate: "tenant:${tenant}:",
		EnforceTenantPrefix:  true,
		MaxScanKeys:          50,
	}, redactor)

	// 1. Auto-scoped tenant read + PII redaction on JSON value
	res, err := eng.Get(context.Background(), "acme", "session:u1")
	if err != nil {
		t.Fatalf("GET session:u1 failed: %v", err)
	}
	valStr, _ := res.Value.(string)
	if strings.Contains(valStr, "123-45-6789") || !strings.Contains(valStr, "[REDACTED]") {
		t.Fatalf("expected SSN redacted in KV JSON, got: %s", valStr)
	}

	// 2. Cross-tenant key escape MUST be blocked!
	if _, err := eng.Get(context.Background(), "acme", "tenant:globex:secret:key"); !errors.Is(err, ErrTenantViolation) {
		t.Fatalf("expected ErrTenantViolation on cross-tenant access, got %v", err)
	}

	// 3. Dangerous commands MUST be blocked!
	for _, cmd := range []string{"FLUSHALL", "KEYS", "CONFIG", "EVAL"} {
		if _, err := eng.Execute(context.Background(), "acme", cmd, []string{"*"}, false, false); !errors.Is(err, ErrCommandBlocked) {
			t.Fatalf("expected %s to be blocked, got %v", cmd, err)
		}
	}

	// 4. Dry-run SET must not mutate store
	dr, err := eng.Set(context.Background(), "acme", "feature:beta", "on", 60, true, false)
	if err != nil || !dr.DryRun {
		t.Fatalf("dry-run SET failed: %+v err=%v", dr, err)
	}
	check, _ := eng.Get(context.Background(), "acme", "feature:beta")
	if check.Value != nil {
		t.Fatalf("dry-run should not have persisted key, got %v", check.Value)
	}

	// 5. Real SET + bounded SCAN returns only acme keys (never globex!)
	if _, err := eng.Set(context.Background(), "acme", "feature:beta", "on", 60, false, false); err != nil {
		t.Fatalf("SET failed: %v", err)
	}
	scan, err := eng.Scan(context.Background(), "acme", "*", 10)
	if err != nil || scan.Count == 0 {
		t.Fatalf("SCAN failed: %+v err=%v", scan, err)
	}
	for _, k := range scan.Keys {
		if !strings.HasPrefix(k, "tenant:acme:") {
			t.Fatalf("SCAN leaked non-acme key: %s", k)
		}
	}
}

func TestKVRealRESP2TCPClient(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	go func() {
		defer serverConn.Close()
		rd := bufio.NewReader(serverConn)
		// Consume *2\r\n$3\r\nGET\r\n$20\r\ntenant:acme:greeting\r\n
		for i := 0; i < 5; i++ {
			_, _ = rd.ReadString('\n')
		}
		_, _ = serverConn.Write([]byte("$5\r\nhello\r\n"))
	}()

	eng := NewEngine(config.KVConfig{
		Enabled:              true,
		Backend:              "redis",
		Addr:                 "mock-resp2:6379",
		EnforceTenantPrefix:  true,
		TenantPrefixTemplate: "tenant:${tenant}:",
	}, nil)
	eng.dialFn = func(context.Context) (net.Conn, error) { return clientConn, nil }
	res, err := eng.Get(context.Background(), "acme", "greeting")
	if err != nil || res.Value != "hello" {
		t.Fatalf("real RESP2 GET failed: %+v err=%v", res, err)
	}
}
