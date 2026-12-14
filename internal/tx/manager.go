package tx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

var (
	ErrTxDisabled    = errors.New("interactive HTTP transactions are disabled")
	ErrTxCapacity    = errors.New("maximum active transaction limit reached")
	ErrTxNotFound    = errors.New("transaction not found or expired")
	ErrTxForbidden   = errors.New("transaction belongs to a different principal")
	ErrTxReadOnly    = errors.New("transaction is read-only")
)

// Session describes an active pinned HTTP transaction.
type Session struct {
	ID           string
	PrincipalSub string
	ReadOnly     bool
	Isolation    string
	CreatedAt    time.Time
	LastUsedAt   time.Time
	ExpiresAt    time.Time

	mu     sync.Mutex
	dbTx   db.Tx
	closed bool
}

// Manager tracks pinned interactive HTTP transactions with idle & max-lifetime reaping.
type Manager struct {
	cfg    config.TxConfig
	engine db.Engine

	mu       sync.RWMutex
	sessions map[string]*Session
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewManager creates a Transaction Manager and starts its background timeout janitor.
func NewManager(cfg config.TxConfig, engine db.Engine) *Manager {
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 30 * time.Second
	}
	if cfg.MaxLifetime <= 0 {
		cfg.MaxLifetime = 5 * time.Minute
	}
	if cfg.MaxActive <= 0 {
		cfg.MaxActive = 64
	}
	m := &Manager{
		cfg:      cfg,
		engine:   engine,
		sessions: make(map[string]*Session),
		stopCh:   make(chan struct{}),
	}
	m.wg.Add(1)
	go m.janitorLoop()
	return m
}

// Begin starts a new pinned database transaction bound to principalSub.
func (m *Manager) Begin(ctx context.Context, principalSub string, opts db.TxOptions) (*Session, error) {
	if !m.cfg.Enabled {
		return nil, ErrTxDisabled
	}

	m.mu.Lock()
	if len(m.sessions) >= m.cfg.MaxActive {
		m.mu.Unlock()
		return nil, ErrTxCapacity
	}
	m.mu.Unlock()

	dbTx, err := m.engine.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}

	id, err := randomTxID()
	if err != nil {
		_ = dbTx.Rollback(context.Background())
		return nil, err
	}

	now := time.Now().UTC()
	sess := &Session{
		ID:           id,
		PrincipalSub: principalSub,
		ReadOnly:     opts.ReadOnly,
		Isolation:    opts.Isolation,
		CreatedAt:    now,
		LastUsedAt:   now,
		ExpiresAt:    now.Add(m.cfg.MaxLifetime),
		dbTx:         dbTx,
	}

	m.mu.Lock()
	if len(m.sessions) >= m.cfg.MaxActive {
		m.mu.Unlock()
		_ = dbTx.Rollback(context.Background())
		return nil, ErrTxCapacity
	}
	m.sessions[id] = sess
	m.mu.Unlock()

	return sess, nil
}

// Query executes a SQL statement inside a pinned transaction, verifying principal ownership.
func (m *Manager) Query(ctx context.Context, txID, principalSub, sql string, params []any, opts db.QueryOptions) (*db.QueryResult, error) {
	sess, err := m.lookup(txID, principalSub)
	if err != nil {
		return nil, err
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed {
		return nil, ErrTxNotFound
	}
	sess.LastUsedAt = time.Now().UTC()
	return sess.dbTx.Query(ctx, sql, params, opts)
}

// Commit commits and removes a pinned transaction.
func (m *Manager) Commit(ctx context.Context, txID, principalSub string) error {
	sess, err := m.take(txID, principalSub)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed {
		return ErrTxNotFound
	}
	sess.closed = true
	return sess.dbTx.Commit(ctx)
}

// Rollback rolls back and removes a pinned transaction.
func (m *Manager) Rollback(ctx context.Context, txID, principalSub string) error {
	sess, err := m.take(txID, principalSub)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed {
		return nil
	}
	sess.closed = true
	return sess.dbTx.Rollback(ctx)
}

// IsReadOnly reports whether the pinned transaction is read-only.
func (m *Manager) IsReadOnly(txID, principalSub string) (bool, error) {
	sess, err := m.lookup(txID, principalSub)
	if err != nil {
		return false, err
	}
	return sess.ReadOnly, nil
}

// ActiveCount returns the number of open transactions for metrics & observability.
func (m *Manager) ActiveCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessions)
}

// Close stops the janitor and cleanly rolls back all remaining active transactions.
func (m *Manager) Close(ctx context.Context) {
	close(m.stopCh)
	m.wg.Wait()

	m.mu.Lock()
	remaining := make([]*Session, 0, len(m.sessions))
	for id, s := range m.sessions {
		remaining = append(remaining, s)
		delete(m.sessions, id)
	}
	m.mu.Unlock()

	for _, s := range remaining {
		s.mu.Lock()
		if !s.closed {
			s.closed = true
			_ = s.dbTx.Rollback(ctx)
		}
		s.mu.Unlock()
	}
}

func (m *Manager) lookup(txID, principalSub string) (*Session, error) {
	m.mu.RLock()
	sess, ok := m.sessions[txID]
	m.mu.RUnlock()
	if !ok {
		return nil, ErrTxNotFound
	}
	if sess.PrincipalSub != principalSub {
		return nil, ErrTxForbidden
	}
	return sess, nil
}

func (m *Manager) take(txID, principalSub string) (*Session, error) {
	m.mu.Lock()
	sess, ok := m.sessions[txID]
	if !ok {
		m.mu.Unlock()
		return nil, ErrTxNotFound
	}
	if sess.PrincipalSub != principalSub {
		m.mu.Unlock()
		return nil, ErrTxForbidden
	}
	delete(m.sessions, txID)
	m.mu.Unlock()
	return sess, nil
}

func (m *Manager) janitorLoop() {
	defer m.wg.Done()
	interval := min(m.cfg.IdleTimeout/2, 5*time.Second)
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.reapExpired()
		}
	}
}

func (m *Manager) reapExpired() {
	now := time.Now().UTC()
	var expired []*Session

	m.mu.Lock()
	for id, s := range m.sessions {
		s.mu.Lock()
		isExpired := now.After(s.ExpiresAt) || now.Sub(s.LastUsedAt) > m.cfg.IdleTimeout
		s.mu.Unlock()
		if isExpired {
			expired = append(expired, s)
			delete(m.sessions, id)
		}
	}
	m.mu.Unlock()

	for _, s := range expired {
		s.mu.Lock()
		if !s.closed {
			s.closed = true
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = s.dbTx.Rollback(ctx)
			cancel()
		}
		s.mu.Unlock()
	}
}

func randomTxID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate tx id: %w", err)
	}
	return "tx_" + hex.EncodeToString(b[:]), nil
}
