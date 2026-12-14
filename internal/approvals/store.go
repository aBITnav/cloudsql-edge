package approvals

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

var (
	ErrApprovalsDisabled = errors.New("human approval workflow is disabled")
	ErrApprovalCapacity  = errors.New("maximum pending approvals reached")
	ErrApprovalNotFound  = errors.New("approval request not found or expired")
	ErrApprovalResolved  = errors.New("approval request has already been resolved")
)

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

// Store manages pending human-in-the-loop approval proposals.
type Store struct {
	cfg        config.ApprovalsConfig
	httpClient *http.Client

	mu        sync.RWMutex
	proposals map[string]*Proposal
}

// NewStore creates an Approvals Store.
func NewStore(cfg config.ApprovalsConfig) *Store {
	if cfg.TTL <= 0 {
		cfg.TTL = 15 * time.Minute
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = 256
	}
	return &Store{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 5 * time.Second},
		proposals:  make(map[string]*Proposal),
	}
}

// Propose registers a new pending mutation approval with its dry-run preview.
func (s *Store) Propose(
	requestedBy, toolName, sql string,
	params []any,
	sessionVars map[string]string,
	preview *db.QueryResult,
) (*Proposal, error) {
	if !s.cfg.Enabled {
		return nil, ErrApprovalsDisabled
	}

	now := time.Now().UTC()
	s.mu.Lock()
	s.pruneExpiredLocked(now)
	pendingCount := 0
	for _, p := range s.proposals {
		if p.Status == StatusPending {
			pendingCount++
		}
	}
	if pendingCount >= s.cfg.MaxPending {
		s.mu.Unlock()
		return nil, ErrApprovalCapacity
	}

	id, err := randomID("apr_")
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}

	prop := &Proposal{
		ID:            id,
		Status:        StatusPending,
		ToolName:      toolName,
		RequestedBy:   requestedBy,
		SQL:           sql,
		Params:        append([]any(nil), params...),
		SessionVars:   maps.Clone(sessionVars),
		Digest:        computeDigest(requestedBy, sql, params, sessionVars),
		DryRunPreview: preview,
		CreatedAt:     now,
		ExpiresAt:     now.Add(s.cfg.TTL),
	}
	s.proposals[id] = prop
	snap := cloneProposal(prop)
	s.mu.Unlock()

	if s.cfg.WebhookURL != "" {
		go s.notifyWebhook(snap)
	}
	return snap, nil
}

// Get retrieves a proposal by ID.
func (s *Store) Get(id string) (*Proposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked(time.Now().UTC())
	p, ok := s.proposals[id]
	if !ok {
		return nil, ErrApprovalNotFound
	}
	return cloneProposal(p), nil
}

// List returns proposals ordered newest-first, optionally filtered by status.
func (s *Store) List(statusFilter Status) []*Proposal {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked(time.Now().UTC())

	out := make([]*Proposal, 0, len(s.proposals))
	for _, p := range s.proposals {
		if statusFilter != "" && p.Status != statusFilter {
			continue
		}
		out = append(out, cloneProposal(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Approve atomically transitions a pending proposal to approved and executes the bound SQL via engine.
func (s *Store) Approve(ctx context.Context, id, approver string, engine db.Engine, maxRows int) (*Proposal, error) {
	now := time.Now().UTC()
	s.mu.Lock()
	s.pruneExpiredLocked(now)
	p, ok := s.proposals[id]
	if !ok {
		s.mu.Unlock()
		return nil, ErrApprovalNotFound
	}
	if p.Status != StatusPending {
		s.mu.Unlock()
		return nil, ErrApprovalResolved
	}
	// Mark resolved before releasing lock to guarantee single execution under concurrency.
	p.Status = StatusApproved
	p.ResolvedBy = approver
	p.ResolvedAt = &now
	sqlText := p.SQL
	params := append([]any(nil), p.Params...)
	sessVars := maps.Clone(p.SessionVars)
	s.mu.Unlock()

	res, err := engine.Query(ctx, sqlText, params, db.QueryOptions{
		MaxRows:     maxRows,
		RowFormat:   db.RowFormatObject,
		Target:      db.TargetPrimary,
		SessionVars: sessVars,
	})
	if err != nil {
		// Revert back to pending on execution error? No — mark failed/rejected so an approval cannot silently replay.
		s.mu.Lock()
		p.Status = StatusRejected
		p.RejectReason = "execution failed: " + err.Error()
		s.mu.Unlock()
		return nil, err
	}

	s.mu.Lock()
	p.ExecResult = res
	snap := cloneProposal(p)
	s.mu.Unlock()
	return snap, nil
}

// Reject marks a pending proposal as rejected.
func (s *Store) Reject(id, rejector, reason string) (*Proposal, error) {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked(now)
	p, ok := s.proposals[id]
	if !ok {
		return nil, ErrApprovalNotFound
	}
	if p.Status != StatusPending {
		return nil, ErrApprovalResolved
	}
	p.Status = StatusRejected
	p.ResolvedBy = rejector
	p.RejectReason = reason
	p.ResolvedAt = &now
	return cloneProposal(p), nil
}

// PendingCount returns active pending proposals for observability.
func (s *Store) PendingCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	count := 0
	for _, p := range s.proposals {
		if p.Status == StatusPending && now.Before(p.ExpiresAt) {
			count++
		}
	}
	return count
}

func (s *Store) pruneExpiredLocked(now time.Time) {
	for id, p := range s.proposals {
		if p.Status == StatusPending && now.After(p.ExpiresAt) {
			p.Status = StatusExpired
		}
		// Keep resolved/expired history for 1 hour for audit lookups, then evict.
		if p.Status != StatusPending && now.Sub(p.ExpiresAt) > time.Hour {
			delete(s.proposals, id)
		}
	}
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
	cp := *p
	cp.Params = append([]any(nil), p.Params...)
	cp.SessionVars = maps.Clone(p.SessionVars)
	return &cp
}
