package pgwire

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/audit"
	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

const (
	pgProtocolV3 = 196608   // 3.0
	pgSSLRequest = 80877103 // 1234.5679
)

// Server implements a governed PostgreSQL v3.0 wire-protocol frontend listener (--pg-wire-listen)
// so legacy BI tools (psql, Metabase, Tableau, JDBC) transparently inherit cloudsql-edge auth,
// JWT->RLS SET LOCAL, ABAC change windows, cumulative quotas, conditional PII DDM, and audit logs.
type Server struct {
	cfg      config.Config
	router   *db.Router
	auth     *auth.Authenticator
	redactor *guardrails.Redactor
	quota    *guardrails.QuotaTracker
	auditLog *audit.Logger
	logger   *slog.Logger
}

// NewServer constructs a governed PostgreSQL wire listener backed by the gateway security pipeline.
func NewServer(
	cfg config.Config,
	router *db.Router,
	authenticator *auth.Authenticator,
	redactor *guardrails.Redactor,
	quota *guardrails.QuotaTracker,
	auditLog *audit.Logger,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		cfg:      cfg,
		router:   router,
		auth:     authenticator,
		redactor: redactor,
		quota:    quota,
		auditLog: auditLog,
		logger:   logger,
	}
}

// ListenAndServe accepts PostgreSQL v3 wire connections on addr until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("pgwire listen %q: %w", addr, err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	s.logger.Info("governed pgwire listener started", "addr", addr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go s.ServeConn(ctx, conn)
	}
}

// ServeConn handles a single PostgreSQL v3 wire connection (works over TCP or in-memory net.Pipe).
func (s *Server) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)

	params, err := readStartup(r, w)
	if err != nil {
		return
	}

	// Authenticate via PasswordMessage carrying a cloudsql-edge JWT or API key (or insecure dev).
	principal, err := s.authenticateWire(ctx, r, w, params)
	if err != nil {
		_ = writeErrorResponse(w, "FATAL", "28P01", err.Error(), "Pass a valid cloudsql-edge JWT or API key as the PostgreSQL password.")
		_ = w.Flush()
		return
	}

	_ = writeAuthOK(w)
	_ = writeParamStatus(w, "server_version", "16.4 (cloudsql-edge governed)")
	_ = writeParamStatus(w, "client_encoding", "UTF8")
	_ = writeReadyForQuery(w, 'I')
	if err := w.Flush(); err != nil {
		return
	}

	dbName := params["database"]
	if dbName == "" {
		dbName = s.cfg.PGWire.DefaultDatabase
	}
	if dbName == "" {
		dbName = "default"
	}

	// Main simple-query protocol loop
	for {
		msgType, payload, err := readFrontendMessage(r)
		if err != nil {
			return
		}
		switch msgType {
		case 'X': // Terminate
			return
		case 'Q': // Simple Query
			sqlText := strings.TrimRight(string(payload), "\x00")
			s.handleSimpleQuery(ctx, w, principal, dbName, sqlText)
			_ = writeReadyForQuery(w, 'I')
			if err := w.Flush(); err != nil {
				return
			}
		default:
			_ = writeErrorResponse(w, "ERROR", "0A000", fmt.Sprintf("unsupported frontend wire message %q", msgType), "Use PostgreSQL simple query protocol.")
			_ = writeReadyForQuery(w, 'I')
			if err := w.Flush(); err != nil {
				return
			}
		}
	}
}

func (s *Server) authenticateWire(ctx context.Context, r *bufio.Reader, w *bufio.Writer, params map[string]string) (auth.Principal, error) {
	// Ask client for CleartextPassword (carries cloudsql-edge Bearer token / API key)
	if err := writeAuthCleartext(w); err != nil {
		return auth.Principal{}, err
	}
	if err := w.Flush(); err != nil {
		return auth.Principal{}, err
	}
	msgType, payload, err := readFrontendMessage(r)
	if err != nil {
		return auth.Principal{}, err
	}
	if msgType != 'p' {
		return auth.Principal{}, errors.New("expected PostgreSQL PasswordMessage ('p')")
	}
	token := strings.TrimSpace(strings.TrimRight(string(payload), "\x00"))
	if token == "" && s.cfg.Auth.AllowInsecureDev {
		attrs := map[string]string{}
		if s.cfg.PGWire.DefaultTenant != "" {
			attrs["tenant_id"] = s.cfg.PGWire.DefaultTenant
		}
		user := params["user"]
		if user == "" {
			user = "pgwire-dev"
		}
		return auth.Principal{
			Subject:    user,
			AuthMethod: "insecure_dev",
			Scopes:     []string{auth.ScopeQueryRead, auth.ScopeQueryWrite},
			Attributes: attrs,
		}, nil
	}
	return s.auth.AuthenticateToken(ctx, token)
}

func (s *Server) handleSimpleQuery(ctx context.Context, w *bufio.Writer, principal auth.Principal, dbName, sqlText string) {
	start := time.Now()
	sqlText = strings.TrimSpace(sqlText)
	if sqlText == "" {
		_ = writeEmptyQueryResponse(w)
		return
	}

	if !principal.CanAccessDatabase(dbName) {
		_ = writeErrorResponse(w, "ERROR", "42501", fmt.Sprintf("principal %q is not permitted to access database %q", principal.Subject, dbName), "")
		return
	}
	eng, err := s.router.Resolve(dbName)
	if err != nil {
		eng, err = s.router.Resolve("default")
		if err != nil {
			_ = writeErrorResponse(w, "ERROR", "3D000", err.Error(), "")
			return
		}
	}

	readOnly := s.cfg.Guardrails.ReadOnlyGlobal || principal.ReadOnly || !principal.HasScope(auth.ScopeQueryWrite)
	analysis, pErr := guardrails.Validate(sqlText, guardrails.Options{
		ReadOnly:            readOnly,
		AllowMultiStatement: false,
		BlockDDL:            s.cfg.Guardrails.BlockDDL,
	})
	if pErr != nil {
		s.logAudit(principal, sqlText, "blocked", pErr.Code, time.Since(start), 0, 0)
		_ = writeErrorResponse(w, "ERROR", "42501", pErr.Message, pErr.Hint)
		return
	}
	if s.cfg.Guardrails.BlockUnfilteredWrites && guardrails.HasUnfilteredWrite(sqlText) {
		s.logAudit(principal, sqlText, "blocked", "UNFILTERED_WRITE_BLOCKED", time.Since(start), 0, 0)
		_ = writeErrorResponse(w, "ERROR", "42501", "UPDATE or DELETE without a WHERE clause is blocked by gateway policy", "Add an explicit WHERE filter.")
		return
	}

	abacCtx := guardrails.ABACContext{
		Principal: principal,
		Kind:      analysis.Kind,
		Database:  dbName,
		Channel:   "pgwire",
	}
	if dec := guardrails.EvaluateABAC(s.cfg.Guardrails.ABACRules, abacCtx); !dec.Allowed {
		s.logAudit(principal, sqlText, "blocked", "ABAC_POLICY_DENIED", time.Since(start), 0, 0)
		_ = writeErrorResponse(w, "ERROR", "42501", dec.Message, fmt.Sprintf("Blocked by ABAC rule %q.", dec.RuleName))
		return
	}

	sessionVars, rlsErr := principal.ResolveRLSSessionVars(s.cfg.Database.RLS)
	if rlsErr != nil {
		_ = writeErrorResponse(w, "ERROR", "42501", rlsErr.Error(), "Authenticate with required RLS claims.")
		return
	}

	qCtx, cancel := context.WithTimeout(ctx, s.cfg.Guardrails.DefaultQueryTimeout)
	defer cancel()
	res, err := eng.Query(qCtx, sqlText, nil, db.QueryOptions{
		MaxRows:     s.cfg.Guardrails.DefaultMaxRows,
		RowFormat:   db.RowFormatObject,
		Target:      db.TargetPrimary,
		ReadOnlyTx:  analysis.CanRouteToReplica(),
		SessionVars: sessionVars,
	})
	if err != nil {
		s.logAudit(principal, sqlText, "error", "QUERY_ERROR", time.Since(start), 0, 0)
		_ = writeErrorResponse(w, "ERROR", "XX000", err.Error(), "")
		return
	}

	piiRedacted := 0
	if s.redactor != nil {
		piiRedacted = s.redactor.RedactResultWithContext(res, false, abacCtx)
	}
	if s.quota != nil {
		if qErr := s.quota.CheckAndConsumeRows(principal.Subject, int64(res.RowCount)); qErr != nil {
			s.logAudit(principal, sqlText, "blocked", "AGENT_QUOTA_EXCEEDED", time.Since(start), res.RowCount, piiRedacted)
			_ = writeErrorResponse(w, "ERROR", "53400", qErr.Message, qErr.Hint)
			return
		}
	}

	s.logAudit(principal, sqlText, "ok", "", time.Since(start), res.RowCount, piiRedacted)

	if len(res.Columns) > 0 {
		_ = writeRowDescription(w, res.Columns)
		for _, row := range res.Rows {
			_ = writeDataRow(w, res.Columns, row)
		}
		_ = writeCommandComplete(w, fmt.Sprintf("SELECT %d", len(res.Rows)))
	} else {
		_ = writeCommandComplete(w, fmt.Sprintf("OK %d", res.RowsAffected))
	}
}

func (s *Server) logAudit(p auth.Principal, sqlText, status, errCode string, dur time.Duration, rows, pii int) {
	if s.auditLog == nil {
		return
	}
	tenant, _ := p.ClaimValue("tenant_id")
	s.auditLog.Record(audit.Event{
		Principal:      p.Subject,
		Tenant:         tenant,
		Channel:        "pgwire",
		Action:         "query",
		SQLFingerprint: audit.FingerprintSQL(sqlText),
		Status:         status,
		ErrorCode:      errCode,
		DurationMS:     float64(dur.Microseconds()) / 1000.0,
		RowCount:       rows,
		PIIRedacted:    pii,
	})
}

// --- PostgreSQL v3.0 Wire Framing Helpers ---

func readStartup(r *bufio.Reader, w *bufio.Writer) (map[string]string, error) {
	for {
		var length int32
		if err := binary.Read(r, binary.BigEndian, &length); err != nil {
			return nil, err
		}
		if length < 8 || length > 65536 {
			return nil, errors.New("invalid startup packet length")
		}
		body := make([]byte, length-4)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		code := int32(binary.BigEndian.Uint32(body[:4]))
		if code == pgSSLRequest {
			// Decline TLS upgrade cleanly so standard clients proceed with cleartext/tunnelled v3 startup.
			if err := w.WriteByte('N'); err != nil {
				return nil, err
			}
			if err := w.Flush(); err != nil {
				return nil, err
			}
			continue
		}
		if code != pgProtocolV3 {
			return nil, fmt.Errorf("unsupported PostgreSQL protocol code %d", code)
		}
		params := make(map[string]string)
		parts := bytes.Split(body[4:], []byte{0})
		for i := 0; i+1 < len(parts); i += 2 {
			k := string(parts[i])
			if k == "" {
				break
			}
			params[k] = string(parts[i+1])
		}
		return params, nil
	}
}

func readFrontendMessage(r *bufio.Reader) (byte, []byte, error) {
	msgType, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	var length int32
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return 0, nil, err
	}
	if length < 4 || length > 4<<20 {
		return 0, nil, errors.New("invalid frontend message length")
	}
	payload := make([]byte, length-4)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return msgType, payload, nil
}

func writeMsg(w *bufio.Writer, typ byte, body []byte) error {
	if err := w.WriteByte(typ); err != nil {
		return err
	}
	if err := binary.Write(w, binary.BigEndian, int32(len(body)+4)); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

func writeAuthCleartext(w *bufio.Writer) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], 3)
	return writeMsg(w, 'R', b[:])
}

func writeAuthOK(w *bufio.Writer) error {
	var b [4]byte
	return writeMsg(w, 'R', b[:])
}

func writeParamStatus(w *bufio.Writer, k, v string) error {
	var buf bytes.Buffer
	buf.WriteString(k)
	buf.WriteByte(0)
	buf.WriteString(v)
	buf.WriteByte(0)
	return writeMsg(w, 'S', buf.Bytes())
}

func writeReadyForQuery(w *bufio.Writer, status byte) error {
	return writeMsg(w, 'Z', []byte{status})
}

func writeEmptyQueryResponse(w *bufio.Writer) error {
	return writeMsg(w, 'I', nil)
}

func writeCommandComplete(w *bufio.Writer, tag string) error {
	return writeMsg(w, 'C', append([]byte(tag), 0))
}

func writeRowDescription(w *bufio.Writer, cols []db.Column) error {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, int16(len(cols)))
	for _, c := range cols {
		buf.WriteString(c.Name)
		buf.WriteByte(0)
		_ = binary.Write(&buf, binary.BigEndian, int32(0))    // table OID
		_ = binary.Write(&buf, binary.BigEndian, int16(0))    // attr num
		_ = binary.Write(&buf, binary.BigEndian, int32(25))   // text OID
		_ = binary.Write(&buf, binary.BigEndian, int16(-1))   // type len
		_ = binary.Write(&buf, binary.BigEndian, int32(-1))   // type mod
		_ = binary.Write(&buf, binary.BigEndian, int16(0))    // text format
	}
	return writeMsg(w, 'T', buf.Bytes())
}

func writeDataRow(w *bufio.Writer, cols []db.Column, row map[string]any) error {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, int16(len(cols)))
	for _, c := range cols {
		v, ok := row[c.Name]
		if !ok || v == nil {
			_ = binary.Write(&buf, binary.BigEndian, int32(-1))
			continue
		}
		s := []byte(fmt.Sprint(v))
		_ = binary.Write(&buf, binary.BigEndian, int32(len(s)))
		buf.Write(s)
	}
	return writeMsg(w, 'D', buf.Bytes())
}

func writeErrorResponse(w *bufio.Writer, severity, sqlstate, msg, hint string) error {
	var buf bytes.Buffer
	buf.WriteByte('S')
	buf.WriteString(severity)
	buf.WriteByte(0)
	buf.WriteByte('C')
	buf.WriteString(sqlstate)
	buf.WriteByte(0)
	buf.WriteByte('M')
	buf.WriteString(msg)
	buf.WriteByte(0)
	if hint != "" {
		buf.WriteByte('H')
		buf.WriteString(hint)
		buf.WriteByte(0)
	}
	buf.WriteByte(0)
	return writeMsg(w, 'E', buf.Bytes())
}
