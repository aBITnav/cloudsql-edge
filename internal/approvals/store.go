package approvals

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

var (
	ErrApprovalsDisabled    = errors.New("human approval workflow is disabled")
	ErrApprovalCapacity     = errors.New("maximum pending approvals reached")
	ErrApprovalNotFound     = errors.New("approval request not found or expired")
	ErrApprovalResolved     = errors.New("approval request has already been resolved")
	ErrInvalidApprovalToken = errors.New("invalid, expired, or tampered approval_token")
)

const approvalTokenPrefix = "cse_apr_v1."

// Status tracks the lifecycle of a 2-phase human-in-the-loop mutation proposal.
type Status string

const (
	StatusPending  Status = "pending"
	StatusApproved Status = "approved"
	StatusRejected Status = "rejected"
	StatusExpired  Status = "expired"
)

// Proposal binds a dry-run previewed SQL mutation to a deterministic digest awaiting human approval.
type Proposal struct {
	ID            string            `json:"approval_id"`
	ApprovalToken string            `json:"approval_token,omitempty"` // Signed HMAC-SHA256 token for tamper-evident multi-replica approval
	Status        Status            `json:"status"`
	ToolName      string            `json:"tool_name,omitempty"`
	RequestedBy   string            `json:"requested_by"`
	ResolvedBy    string            `json:"resolved_by,omitempty"`
	RejectReason  string            `json:"reject_reason,omitempty"`
	SQL           string            `json:"sql"`
	Params        []any             `json:"params,omitempty"`
	SessionVars   map[string]string `json:"session_vars,omitempty"`
	Digest        string            `json:"digest"`
	DryRunPreview *db.QueryResult   `json:"dry_run_preview,omitempty"`
	ExecResult    *db.QueryResult   `json:"exec_result,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	ExpiresAt     time.Time         `json:"expires_at"`
	ResolvedAt    *time.Time        `json:"resolved_at,omitempty"`
}

type approvalTokenPayload struct {
	ApprovalID  string `json:"aid"`
	Digest      string `json:"dig"`
	RequestedBy string `json:"req"`
	ExpiresAt   int64  `json:"exp"`
}

// Backend abstracts persistence for single-instance memory or multi-replica Cloud SQL tables.
type Backend interface {
	EnsureSchema(ctx context.Context) error
	Insert(ctx context.Context, p *Proposal, maxPending int) error
	Get(ctx context.Context, id string, now time.Time) (*Proposal, error)
	List(ctx context.Context, status Status, now time.Time) ([]*Proposal, error)
	ClaimForApprove(ctx context.Context, id, approver string, now time.Time) (*Proposal, error)
	SaveOutcome(ctx context.Context, id string, status Status, rejectReason string, res *db.QueryResult) error
	Reject(ctx context.Context, id, rejector, reason string, now time.Time) (*Proposal, error)
	PendingCount(ctx context.Context, now time.Time) int
}

// Store manages pending human-in-the-loop approval proposals across memory or multi-replica Cloud SQL.
type Store struct {
	cfg        config.ApprovalsConfig
	backend    Backend
	secret     []byte
	httpClient *http.Client
}

// NewStore creates an Approvals Store backed by memory or Cloud SQL (`_cloudsql_edge_approvals`).
// If cfg.SigningSecret is empty, fallbackSecret (typically the gateway's active JWT signing key) is used.
func NewStore(cfg config.ApprovalsConfig, engine db.Engine, fallbackSecret string) *Store {
	if cfg.TTL <= 0 {
		cfg.TTL = 15 * time.Minute
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = 256
	}
	if cfg.TableName == "" {
		cfg.TableName = "_cloudsql_edge_approvals"
	}

	secret := strings.TrimSpace(cfg.SigningSecret)
	if secret == "" {
		secret = strings.TrimSpace(fallbackSecret)
	}

	var backend Backend
	if strings.EqualFold(cfg.Backend, "database") && engine != nil && engine.Dialect() != config.EngineMock {
		backend = NewSQLBackend(engine, cfg.TableName)
	} else {
		backend = newMemoryBackend()
	}

	return &Store{
		cfg:        cfg,
		backend:    backend,
		secret:     []byte(secret),
		httpClient: &http.Client{Timeout: 5 * time.Second},
	}
}

// NewStoreWithBackend creates a Store with an explicit Backend (ideal for multi-replica SQL tests).
func NewStoreWithBackend(cfg config.ApprovalsConfig, backend Backend, signingSecret string) *Store {
	if cfg.TTL <= 0 {
		cfg.TTL = 15 * time.Minute
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = 256
	}
	return &Store{
		cfg:        cfg,
		backend:    backend,
		secret:     []byte(signingSecret),
		httpClient: &http.Client{Timeout: 5 * time.Second},
	}
}

// EnsureSchema initializes the underlying approval table when backed by Cloud SQL.
func (s *Store) EnsureSchema(ctx context.Context) error {
	return s.backend.EnsureSchema(ctx)
}

// BackendName reports the active backend mode ("database" or "memory").
func (s *Store) BackendName() string {
	if _, ok := s.backend.(*SQLBackend); ok {
		return "database"
	}
	return "memory"
}

// Propose registers a new pending mutation approval with its dry-run preview and signed HMAC token.
func (s *Store) Propose(
	ctx context.Context,
	requestedBy, toolName, sql string,
	params []any,
	sessionVars map[string]string,
	preview *db.QueryResult,
) (*Proposal, error) {
	if !s.cfg.Enabled {
		return nil, ErrApprovalsDisabled
	}

	id, err := randomID("apr_")
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	expiresAt := now.Add(s.cfg.TTL)
	digest := computeDigest(requestedBy, sql, params, sessionVars)

	prop := &Proposal{
		ID:            id,
		Status:        StatusPending,
		ToolName:      toolName,
		RequestedBy:   requestedBy,
		SQL:           sql,
		Params:        append([]any(nil), params...),
		SessionVars:   maps.Clone(sessionVars),
		Digest:        digest,
		DryRunPreview: preview,
		CreatedAt:     now,
		ExpiresAt:     expiresAt,
	}

	if len(s.secret) > 0 {
		tok, err := s.signApprovalToken(prop)
		if err != nil {
			return nil, err
		}
		prop.ApprovalToken = tok
	}

	if err := s.backend.Insert(ctx, prop, s.cfg.MaxPending); err != nil {
		return nil, err
	}

	snap := cloneProposal(prop)
	if s.cfg.WebhookURL != "" {
		go s.notifyWebhook(snap)
	}
	return snap, nil
}

// Get retrieves a proposal by ID.
func (s *Store) Get(ctx context.Context, id string) (*Proposal, error) {
	return s.backend.Get(ctx, id, time.Now().UTC())
}

// List returns proposals ordered newest-first, optionally filtered by status.
func (s *Store) List(ctx context.Context, statusFilter Status) ([]*Proposal, error) {
	return s.backend.List(ctx, statusFilter, time.Now().UTC())
}

// VerifyApprovalToken validates an HMAC-SHA256 approval_token against a Proposal and current time.
func (s *Store) VerifyApprovalToken(token string, prop *Proposal, now time.Time) error {
	if len(s.secret) == 0 {
		return ErrInvalidApprovalToken
	}
	if !strings.HasPrefix(token, approvalTokenPrefix) {
		return ErrInvalidApprovalToken
	}
	rest := strings.TrimPrefix(token, approvalTokenPrefix)
	parts := strings.Split(rest, ".")
	if len(parts) != 2 {
		return ErrInvalidApprovalToken
	}

	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(parts[0]))
	expectedSig := mac.Sum(nil)

	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(gotSig, expectedSig) {
		return ErrInvalidApprovalToken
	}

	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ErrInvalidApprovalToken
	}
	var payload approvalTokenPayload
	if err := json.Unmarshal(rawPayload, &payload); err != nil {
		return ErrInvalidApprovalToken
	}

	if now.UTC().Unix() > payload.ExpiresAt {
		return ErrInvalidApprovalToken
	}
	if payload.ApprovalID != prop.ID || payload.RequestedBy != prop.RequestedBy {
		return ErrInvalidApprovalToken
	}
	// Recompute digest from live stored SQL + params + RLS vars to detect any DB-level tampering!
	liveDigest := computeDigest(prop.RequestedBy, prop.SQL, prop.Params, prop.SessionVars)
	if payload.Digest != liveDigest || prop.Digest != liveDigest {
		return ErrInvalidApprovalToken
	}
	return nil
}

// Approve atomically claims a pending proposal, verifies any signed approval_token,
// and executes the bound SQL exactly once via engine.
func (s *Store) Approve(ctx context.Context, id, approver, approvalToken string, engine db.Engine, maxRows int) (*Proposal, error) {
	now := time.Now().UTC()

	// Pre-verify token before claiming so an invalid token doesn't burn the pending proposal.
	if s.cfg.RequireSignedToken || strings.TrimSpace(approvalToken) != "" {
		if strings.TrimSpace(approvalToken) == "" {
			return nil, ErrInvalidApprovalToken
		}
		existing, err := s.backend.Get(ctx, id, now)
		if err != nil {
			return nil, err
		}
		if existing.Status != StatusPending {
			return nil, ErrApprovalResolved
		}
		if err := s.VerifyApprovalToken(approvalToken, existing, now); err != nil {
			return nil, err
		}
	}

	// Atomic claim across single-instance memory or multi-replica Cloud SQL table.
	claimed, err := s.backend.ClaimForApprove(ctx, id, approver, now)
	if err != nil {
		return nil, err
	}

	// Re-verify digest integrity on the claimed snapshot (prevents TOCTOU tampering).
	liveDigest := computeDigest(claimed.RequestedBy, claimed.SQL, claimed.Params, claimed.SessionVars)
	if claimed.Digest != liveDigest {
		_ = s.backend.SaveOutcome(ctx, id, StatusRejected, "integrity digest mismatch", nil)
		return nil, ErrInvalidApprovalToken
	}

	res, err := engine.Query(ctx, claimed.SQL, claimed.Params, db.QueryOptions{
		MaxRows:     maxRows,
		RowFormat:   db.RowFormatObject,
		Target:      db.TargetPrimary,
		SessionVars: claimed.SessionVars,
	})
	if err != nil {
		_ = s.backend.SaveOutcome(ctx, id, StatusRejected, "execution failed: "+err.Error(), nil)
		return nil, err
	}

	_ = s.backend.SaveOutcome(ctx, id, StatusApproved, "", res)
	claimed.ExecResult = res
	return claimed, nil
}

// Reject marks a pending proposal as rejected.
func (s *Store) Reject(ctx context.Context, id, rejector, reason string) (*Proposal, error) {
	return s.backend.Reject(ctx, id, rejector, reason, time.Now().UTC())
}

// PendingCount returns active pending proposals for observability.
func (s *Store) PendingCount(ctx context.Context) int {
	return s.backend.PendingCount(ctx, time.Now().UTC())
}

func (s *Store) signApprovalToken(p *Proposal) (string, error) {
	payloadBytes, err := json.Marshal(approvalTokenPayload{
		ApprovalID:  p.ID,
		Digest:      p.Digest,
		RequestedBy: p.RequestedBy,
		ExpiresAt:   p.ExpiresAt.UTC().Unix(),
	})
	if err != nil {
		return "", err
	}
	encPayload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(encPayload))
	encSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return approvalTokenPrefix + encPayload + "." + encSig, nil
}

func (s *Store) notifyWebhook(p *Proposal) {
	payload, err := json.Marshal(map[string]any{
		"event":    "cloudsql_edge.approval_requested",
		"proposal": p,
	})
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, s.cfg.WebhookURL, bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

func computeDigest(sub, sql string, params []any, sessionVars map[string]string) string {
	b, _ := json.Marshal(map[string]any{
		"sub":  sub,
		"sql":  sql,
		"p":    params,
		"vars": sessionVars,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func randomID(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func cloneProposal(p *Proposal) *Proposal {
	if p == nil {
		return nil
	}
	cp := *p
	cp.Params = append([]any(nil), p.Params...)
	cp.SessionVars = maps.Clone(p.SessionVars)
	return &cp
}

// --- In-Memory Backend ---

type memoryBackend struct {
	mu        sync.RWMutex
	proposals map[string]*Proposal
}

func newMemoryBackend() *memoryBackend {
	return &memoryBackend{proposals: make(map[string]*Proposal)}
}

func (m *memoryBackend) EnsureSchema(_ context.Context) error { return nil }

func (m *memoryBackend) Insert(_ context.Context, p *Proposal, maxPending int) error {
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	pending := 0
	for _, cur := range m.proposals {
		if cur.Status == StatusPending {
			pending++
		}
	}
	if pending >= maxPending {
		return ErrApprovalCapacity
	}
	m.proposals[p.ID] = cloneProposal(p)
	return nil
}

func (m *memoryBackend) Get(_ context.Context, id string, now time.Time) (*Proposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	p, ok := m.proposals[id]
	if !ok {
		return nil, ErrApprovalNotFound
	}
	return cloneProposal(p), nil
}

func (m *memoryBackend) List(_ context.Context, status Status, now time.Time) ([]*Proposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	out := make([]*Proposal, 0, len(m.proposals))
	for _, p := range m.proposals {
		if status != "" && p.Status != status {
			continue
		}
		out = append(out, cloneProposal(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *memoryBackend) ClaimForApprove(_ context.Context, id, approver string, now time.Time) (*Proposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	p, ok := m.proposals[id]
	if !ok {
		return nil, ErrApprovalNotFound
	}
	if p.Status != StatusPending {
		return nil, ErrApprovalResolved
	}
	p.Status = StatusApproved
	p.ResolvedBy = approver
	t := now
	p.ResolvedAt = &t
	return cloneProposal(p), nil
}

func (m *memoryBackend) SaveOutcome(_ context.Context, id string, status Status, rejectReason string, res *db.QueryResult) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.proposals[id]; ok {
		p.Status = status
		if rejectReason != "" {
			p.RejectReason = rejectReason
		}
		p.ExecResult = res
	}
	return nil
}

func (m *memoryBackend) Reject(_ context.Context, id, rejector, reason string, now time.Time) (*Proposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	p, ok := m.proposals[id]
	if !ok {
		return nil, ErrApprovalNotFound
	}
	if p.Status != StatusPending {
		return nil, ErrApprovalResolved
	}
	p.Status = StatusRejected
	p.ResolvedBy = rejector
	p.RejectReason = reason
	t := now
	p.ResolvedAt = &t
	return cloneProposal(p), nil
}

func (m *memoryBackend) PendingCount(_ context.Context, now time.Time) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, p := range m.proposals {
		if p.Status == StatusPending && now.Before(p.ExpiresAt) {
			count++
		}
	}
	return count
}

func (m *memoryBackend) pruneLocked(now time.Time) {
	for id, p := range m.proposals {
		if p.Status == StatusPending && now.After(p.ExpiresAt) {
			p.Status = StatusExpired
		}
		if p.Status != StatusPending && now.Sub(p.ExpiresAt) > time.Hour {
			delete(m.proposals, id)
		}
	}
}
