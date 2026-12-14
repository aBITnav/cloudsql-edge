package pgwire

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/audit"
	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

func TestPGWireGovernedHandshakeDDMAndDDLBlock(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	cfg := config.Default()
	cfg.Environment = "development"
	cfg.Database.Engine = config.EngineMock
	cfg.Database.RLS = config.RLSConfig{
		Enabled:       true,
		RequireClaims: []string{"tenant_id"},
		SessionVars:   map[string]string{"app.current_tenant": "${claim.tenant_id}"},
	}
	cfg.Auth.SigningKeys = []config.SigningKey{{KeyID: "k1", Secret: secret}}
	cfg.Guardrails.BlockDDL = true
	cfg.Guardrails.PII = config.PIIConfig{
		Enabled:     true,
		ApplyToHTTP: true,
		Columns: []config.ColumnPolicy{
			{Column: "users.email", Action: "mask"},
		},
	}

	authenticator, err := auth.NewAuthenticator(cfg.Auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := authenticator.MintToken("k1", auth.Claims{
		Issuer:     cfg.Auth.Issuer,
		Subject:    "metabase-bi",
		IssuedAt:   time.Now().UTC().Unix(),
		ExpiresAt:  time.Now().UTC().Add(time.Hour).Unix(),
		Scopes:     []string{auth.ScopeQueryRead, auth.ScopeQueryWrite},
		Attributes: map[string]string{"tenant_id": "acme"},
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := db.NewMockEngine()
	router := db.NewRouter(eng, 0, time.Second)
	redactor := guardrails.NewRedactor(cfg.Guardrails.PII)
	quota := guardrails.NewQuotaTracker(cfg.Guardrails.Quota)
	auditLog := audit.NewLogger(50, "")
	srv := NewServer(cfg, router, authenticator, redactor, quota, auditLog, nil)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.ServeConn(context.Background(), serverConn)
	}()

	cr := bufio.NewReader(clientConn)

	// 1. Send SSLRequest -> expect 'N'
	var sslReq [8]byte
	binary.BigEndian.PutUint32(sslReq[0:4], 8)
	binary.BigEndian.PutUint32(sslReq[4:8], pgSSLRequest)
	_, _ = clientConn.Write(sslReq[:])
	b, err := cr.ReadByte()
	if err != nil || b != 'N' {
		t.Fatalf("expected SSL refusal 'N', got %q err=%v", b, err)
	}

	// 2. Send StartupMessage (protocol 3.0)
	var startBody bytes.Buffer
	_ = binary.Write(&startBody, binary.BigEndian, int32(pgProtocolV3))
	startBody.WriteString("user\x00metabase\x00database\x00default\x00\x00")
	var startFrame bytes.Buffer
	_ = binary.Write(&startFrame, binary.BigEndian, int32(startBody.Len()+4))
	startFrame.Write(startBody.Bytes())
	_, _ = clientConn.Write(startFrame.Bytes())

	// Expect AuthenticationCleartextPassword ('R')
	typ, _, err := readBackendMsg(cr)
	if err != nil || typ != 'R' {
		t.Fatalf("expected 'R' cleartext auth request, got %q err=%v", typ, err)
	}

	// 3. Send PasswordMessage ('p') carrying cloudsql-edge JWT
	sendFrontendMsg(t, clientConn, 'p', append([]byte(tok), 0))

	// Drain until ReadyForQuery ('Z')
	for {
		mt, _, err := readBackendMsg(cr)
		if err != nil {
			t.Fatalf("startup drain error: %v", err)
		}
		if mt == 'Z' {
			break
		}
	}

	// 4. Send Simple Query ('Q') -> expect masked email DataRow (and NO Globex tenant leak!)
	sendFrontendMsg(t, clientConn, 'Q', append([]byte("SELECT id, email FROM users WHERE active = true"), 0))
	var rowsSeen []string
	for {
		mt, payload, err := readBackendMsg(cr)
		if err != nil {
			t.Fatalf("query read error: %v", err)
		}
		if mt == 'D' {
			rowsSeen = append(rowsSeen, string(payload))
		}
		if mt == 'Z' {
			break
		}
	}
	joined := strings.Join(rowsSeen, "\n")
	if !strings.Contains(joined, "a***@example.com") || strings.Contains(joined, "alice@example.com") || strings.Contains(joined, "globex") {
		t.Fatalf("unexpected governed PG wire DataRows: %q", joined)
	}

	// 5. Send blocked DDL ('Q' DROP TABLE) -> expect ErrorResponse ('E') with 42501
	sendFrontendMsg(t, clientConn, 'Q', append([]byte("DROP TABLE users"), 0))
	gotErr := false
	for {
		mt, payload, err := readBackendMsg(cr)
		if err != nil {
			t.Fatalf("ddl error read: %v", err)
		}
		if mt == 'E' && strings.Contains(string(payload), "42501") {
			gotErr = true
		}
		if mt == 'Z' {
			break
		}
	}
	if !gotErr {
		t.Fatal("expected PostgreSQL ErrorResponse (42501) for blocked DDL")
	}

	// 6. Send Terminate ('X') and verify audit log captured pgwire events
	sendFrontendMsg(t, clientConn, 'X', nil)
	<-done

	events := auditLog.Query(audit.Filter{Channel: "pgwire", Limit: 10})
	if len(events) < 2 {
		t.Fatalf("expected >=2 pgwire audit events, got %d", len(events))
	}
}

func sendFrontendMsg(t *testing.T, w io.Writer, typ byte, payload []byte) {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteByte(typ)
	_ = binary.Write(&buf, binary.BigEndian, int32(len(payload)+4))
	buf.Write(payload)
	if _, err := w.Write(buf.Bytes()); err != nil {
		t.Fatalf("write frontend msg %q: %v", typ, err)
	}
}

func readBackendMsg(r *bufio.Reader) (byte, []byte, error) {
	typ, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	var length int32
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, length-4)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return typ, payload, nil
}
