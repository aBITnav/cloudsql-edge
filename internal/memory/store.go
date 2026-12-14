package memory

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/vector"
)

var (
	ErrMemoryDisabled  = errors.New("agent memory bank is disabled")
	ErrMemoryNotFound  = errors.New("memory entry not found")
	ErrSessionNotFound = errors.New("agent session not found")
)

// Tier distinguishes Working, Episodic, and Semantic agent memory layers.
type Tier string

const (
	TierWorking  Tier = "working"
	TierEpisodic Tier = "episodic"
	TierSemantic Tier = "semantic"
)

// Entry represents a single tenant-isolated agent memory item with recency decay metadata.
type Entry struct {
	ID         string         `json:"memory_id"`
	ScopeKey   string         `json:"-"`
	Tenant     string         `json:"tenant,omitempty"`
	UserID     string         `json:"user_id"`
	Tier       Tier           `json:"tier"`
	Content    string         `json:"content"`
	Metadata   map[string]any `json:"metadata,omitempty"`
	Score      float64        `json:"score,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	ExpiresAt  time.Time      `json:"expires_at"`
	embedding  []float64
}

// SessionEvent represents one ordered turn/event inside an ADK / Vertex AI agent session.
type SessionEvent struct {
	ID        string         `json:"event_id"`
	Author    string         `json:"author"` // "user" | "agent" | "tool"
	Content   string         `json:"content"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	Timestamp time.Time      `json:"timestamp"`
}

// Session stores durable, tenant-scoped conversation state & event history for ADK / Cloud Run agents.
type Session struct {
	ID        string         `json:"session_id"`
	AppName   string         `json:"app_name"`
	Tenant    string         `json:"tenant,omitempty"`
	UserID    string         `json:"user_id"`
	State     map[string]any `json:"state"`
	Events    []SessionEvent `json:"events"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	scopeKey  string
}

var (
	rePoisonDirectives = regexp.MustCompile(`(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+prompt|<\/?untrusted_database_rows>)`)
	reMemSSN           = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	reMemJWT           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reMemGCPKey        = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)
)

// Store provides tenant-isolated multi-tier Agent Memory (with time-decay hybrid retrieval & poisoning guardrails)
// plus ADK-compatible Session persistence.
type Store struct {
	cfg      config.MemoryConfig
	embedder vector.Embedder
	nowFunc  func() time.Time

	mu       sync.RWMutex
	memories map[string]map[string]*Entry // scopeKey -> memory_id -> Entry
	sessions map[string]*Session          // session_id -> Session
}

// NewStore creates a tenant-isolated Agent Memory & Session Store.
func NewStore(cfg config.MemoryConfig, embedder vector.Embedder) *Store {
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 7 * 24 * time.Hour
	}
	if cfg.MaxEntriesPerTenant <= 0 {
		cfg.MaxEntriesPerTenant = 1000
	}
	if cfg.DecayLambdaPerHour <= 0 {
		cfg.DecayLambdaPerHour = 0.01 // ~50% decay after ~69 hours
	}
	return &Store{
		cfg:      cfg,
		embedder: embedder,
		nowFunc:  time.Now,
		memories: make(map[string]map[string]*Entry),
		sessions: make(map[string]*Session),
	}
}

// Put stores a memory entry strictly inside (tenant, userID), scrubbing PII & prompt-injection directives first.
func (s *Store) Put(ctx context.Context, tenant, userID string, tier Tier, content string, metadata map[string]any, ttl time.Duration) (*Entry, error) {
	if !s.cfg.Enabled {
		return nil, ErrMemoryDisabled
	}
	if tier == "" {
		tier = TierEpisodic
	}
	if ttl <= 0 {
		ttl = s.cfg.DefaultTTL
	}
	sanitized := strings.TrimSpace(content)
	if sanitized == "" {
		return nil, errors.New("memory content must not be empty")
	}
	if s.cfg.ScrubPoisoning {
		sanitized = sanitizeMemoryContent(sanitized)
	}

	vec := s.computeVector(ctx, sanitized)
	var rb [6]byte
	_, _ = rand.Read(rb[:])
	id := "mem_" + hex.EncodeToString(rb[:])
	now := s.nowFunc().UTC()
	scope := scopeKey(tenant, userID)

	entry := &Entry{
		ID:        id,
		ScopeKey:  scope,
		Tenant:    tenant,
		UserID:    userID,
		Tier:      tier,
		Content:   sanitized,
		Metadata:  metadata,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
		embedding: vec,
	}

	s.mu.Lock()
	bucket := s.memories[scope]
	if bucket == nil {
		bucket = make(map[string]*Entry)
		s.memories[scope] = bucket
	}
	if len(bucket) >= s.cfg.MaxEntriesPerTenant {
		evictOldestMemory(bucket)
	}
	bucket[id] = entry
	cp := *entry
	s.mu.Unlock()
	return &cp, nil
}

// Search retrieves topK memories strictly within (tenant, userID) ranked by time-decayed cosine + keyword similarity.
func (s *Store) Search(ctx context.Context, tenant, userID, query string, tier Tier, topK int) ([]Entry, error) {
	if !s.cfg.Enabled {
		return nil, ErrMemoryDisabled
	}
	if topK <= 0 || topK > 50 {
		topK = 5
	}
	qVec := s.computeVector(ctx, query)
	qTerms := tokenSet(query)
	now := s.nowFunc().UTC()
	scope := scopeKey(tenant, userID)

	s.mu.Lock()
	bucket := s.memories[scope]
	var scored []Entry
	for id, e := range bucket {
		if now.After(e.ExpiresAt) {
			delete(bucket, id)
			continue
		}
		if tier != "" && e.Tier != tier {
			continue
		}
		sim := cosine(qVec, e.embedding)
		kw := keywordOverlap(qTerms, tokenSet(e.Content))
		ageHours := math.Max(0, now.Sub(e.CreatedAt).Hours())
		decay := math.Exp(-s.cfg.DecayLambdaPerHour * ageHours)
		finalScore := (0.65*sim + 0.35*kw) * decay
		cp := *e
		cp.Score = math.Round(finalScore*10000) / 10000
		scored = append(scored, cp)
	}
	s.mu.Unlock()

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		return scored[i].CreatedAt.After(scored[j].CreatedAt)
	})
	if len(scored) > topK {
		scored = scored[:topK]
	}
	return scored, nil
}

// Forget removes a memory entry strictly owned by (tenant, userID).
func (s *Store) Forget(tenant, userID, memoryID string) error {
	if !s.cfg.Enabled {
		return ErrMemoryDisabled
	}
	scope := scopeKey(tenant, userID)
	s.mu.Lock()
	defer s.mu.Unlock()
	bucket := s.memories[scope]
	if bucket == nil {
		return ErrMemoryNotFound
	}
	if _, ok := bucket[memoryID]; !ok {
		return ErrMemoryNotFound
	}
	delete(bucket, memoryID)
	return nil
}

// --- ADK Session Persistence ---

// CreateSession initializes a tenant-isolated ADK session.
func (s *Store) CreateSession(tenant, userID, appName string, initialState map[string]any) (*Session, error) {
	if !s.cfg.Enabled {
		return nil, ErrMemoryDisabled
	}
	var rb [6]byte
	_, _ = rand.Read(rb[:])
	id := "sess_" + hex.EncodeToString(rb[:])
	now := s.nowFunc().UTC()
	state := make(map[string]any, len(initialState))
	for k, v := range initialState {
		state[k] = v
	}
	sess := &Session{
		ID:        id,
		AppName:   appName,
		Tenant:    tenant,
		UserID:    userID,
		State:     state,
		Events:    []SessionEvent{},
		CreatedAt: now,
		UpdatedAt: now,
		scopeKey:  scopeKey(tenant, userID),
	}
	s.mu.Lock()
	s.sessions[id] = sess
	cp := cloneSession(sess)
	s.mu.Unlock()
	return cp, nil
}

// GetSession retrieves a session strictly owned by (tenant, userID).
func (s *Store) GetSession(tenant, userID, sessionID string) (*Session, error) {
	if !s.cfg.Enabled {
		return nil, ErrMemoryDisabled
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[sessionID]
	if !ok || sess.scopeKey != scopeKey(tenant, userID) {
		return nil, ErrSessionNotFound
	}
	return cloneSession(sess), nil
}

// AppendEvent appends a scrubbed event and optional state delta into an existing ADK session.
func (s *Store) AppendEvent(tenant, userID, sessionID, author, content string, stateDelta map[string]any) (*Session, error) {
	if !s.cfg.Enabled {
		return nil, ErrMemoryDisabled
	}
	if s.cfg.ScrubPoisoning {
		content = sanitizeMemoryContent(content)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok || sess.scopeKey != scopeKey(tenant, userID) {
		return nil, ErrSessionNotFound
	}
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	now := s.nowFunc().UTC()
	sess.Events = append(sess.Events, SessionEvent{
		ID:        "sevt_" + hex.EncodeToString(rb[:]),
		Author:    author,
		Content:   content,
		Timestamp: now,
	})
	for k, v := range stateDelta {
		sess.State[k] = v
	}
	sess.UpdatedAt = now
	return cloneSession(sess), nil
}

// DeleteSession deletes a session strictly owned by (tenant, userID).
func (s *Store) DeleteSession(tenant, userID, sessionID string) error {
	if !s.cfg.Enabled {
		return ErrMemoryDisabled
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok || sess.scopeKey != scopeKey(tenant, userID) {
		return ErrSessionNotFound
	}
	delete(s.sessions, sessionID)
	return nil
}

func (s *Store) computeVector(ctx context.Context, text string) []float64 {
	if s.embedder != nil {
		if v, err := s.embedder.Embed(ctx, text, 16); err == nil && len(v) > 0 {
			return v
		}
	}
	// Deterministic hashed bag-of-words unit vector fallback (zero external deps).
	const dims = 32
	vec := make([]float64, dims)
	for tok := range tokenSet(text) {
		var h uint32 = 2166136261
		for i := 0; i < len(tok); i++ {
			h ^= uint32(tok[i])
			h *= 16777619
		}
		vec[h%dims] += 1.0
	}
	var norm float64
	for _, x := range vec {
		norm += x * x
	}
	if norm > 0 {
		scale := math.Sqrt(norm)
		for i := range vec {
			vec[i] /= scale
		}
	}
	return vec
}

func sanitizeMemoryContent(s string) string {
	s = rePoisonDirectives.ReplaceAllString(s, "[FILTERED_DIRECTIVE]")
	s = reMemSSN.ReplaceAllString(s, "[REDACTED_SSN]")
	s = reMemJWT.ReplaceAllString(s, "[REDACTED_JWT]")
	s = reMemGCPKey.ReplaceAllString(s, "[REDACTED_GCP_KEY]")
	return s
}

func scopeKey(tenant, userID string) string { return tenant + "|" + userID }

func evictOldestMemory(bucket map[string]*Entry) {
	var oldestID string
	var oldestAt time.Time
	for id, e := range bucket {
		if oldestID == "" || e.CreatedAt.Before(oldestAt) {
			oldestID = id
			oldestAt = e.CreatedAt
		}
	}
	if oldestID != "" {
		delete(bucket, oldestID)
	}
}

func cloneSession(s *Session) *Session {
	cp := *s
	cp.State = make(map[string]any, len(s.State))
	for k, v := range s.State {
		cp.State[k] = v
	}
	cp.Events = append([]SessionEvent(nil), s.Events...)
	return &cp
}

func tokenSet(s string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, f := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}) {
		if len(f) >= 2 {
			out[f] = struct{}{}
		}
	}
	return out
}

func keywordOverlap(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	return float64(inter) / float64(len(a))
}

func cosine(a, b []float64) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		dot += a[i] * b[i]
		na += a[i] * a[i]
		nb += b[i] * b[i]
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}
