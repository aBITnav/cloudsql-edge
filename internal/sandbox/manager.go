package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	sqladmin "google.golang.org/api/sqladmin/v1"
)

var (
	ErrSandboxDisabled = errors.New("ephemeral Cloud SQL PITR sandboxes are disabled")
	ErrSandboxCapacity = errors.New("maximum active sandboxes reached")
	ErrSandboxNotFound = errors.New("sandbox not found")
)

// Instance describes an ephemeral Cloud SQL PITR clone sandbox created for safe agent testing.
type Instance struct {
	ID             string    `json:"sandbox_id"`
	Project        string    `json:"project"`
	SourceInstance string    `json:"source_instance"`
	CloneName      string    `json:"clone_instance_name"`
	PointInTime    string    `json:"point_in_time,omitempty"`
	CreatedBy      string    `json:"created_by"`
	Status         string    `json:"status"` // "cloning", "ready", "deleted"
	OperationName  string    `json:"operation_name,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// Cloner abstracts the public Cloud SQL Admin API Instances.Clone / Instances.Delete operations.
type Cloner interface {
	Clone(ctx context.Context, project, sourceInstance, destName, pointInTime string) (opName string, err error)
	Delete(ctx context.Context, project, instanceName string) error
}

// CloudSQLAdminCloner invokes the official public Cloud SQL Admin API v1.
type CloudSQLAdminCloner struct{}

func (CloudSQLAdminCloner) Clone(ctx context.Context, project, sourceInstance, destName, pointInTime string) (string, error) {
	svc, err := sqladmin.NewService(ctx)
	if err != nil {
		return "", fmt.Errorf("init sqladmin client: %w", err)
	}
	cloneCtx := &sqladmin.CloneContext{
		DestinationInstanceName: destName,
	}
	if strings.TrimSpace(pointInTime) != "" {
		cloneCtx.PointInTime = pointInTime
	}
	op, err := svc.Instances.Clone(project, sourceInstance, &sqladmin.InstancesCloneRequest{
		CloneContext: cloneCtx,
	}).Context(ctx).Do()
	if err != nil {
		return "", err
	}
	return op.Name, nil
}

func (CloudSQLAdminCloner) Delete(ctx context.Context, project, instanceName string) error {
	svc, err := sqladmin.NewService(ctx)
	if err != nil {
		return err
	}
	_, err = svc.Instances.Delete(project, instanceName).Context(ctx).Do()
	return err
}

// MockCloner simulates Cloud SQL PITR cloning offline for local development & CI tests.
type MockCloner struct {
	mu      sync.Mutex
	Cloned  []string
	Deleted []string
}

func (m *MockCloner) Clone(_ context.Context, _, _, destName, _ string) (string, error) {
	m.mu.Lock()
	m.Cloned = append(m.Cloned, destName)
	m.mu.Unlock()
	return "mock-op-" + destName, nil
}

func (m *MockCloner) Delete(_ context.Context, _, instanceName string) error {
	m.mu.Lock()
	m.Deleted = append(m.Deleted, instanceName)
	m.mu.Unlock()
	return nil
}

// Manager tracks TTL-bounded ephemeral Cloud SQL PITR sandboxes and automatically reaps expired clones.
type Manager struct {
	cfg    config.SandboxConfig
	cloner Cloner

	mu        sync.RWMutex
	sandboxes map[string]*Instance
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

// NewManager starts a Sandbox Manager with automatic TTL cleanup.
func NewManager(cfg config.SandboxConfig, cloner Cloner) *Manager {
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 30 * time.Minute
	}
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = 4 * time.Hour
	}
	if cfg.MaxActive <= 0 {
		cfg.MaxActive = 5
	}
	if cloner == nil {
		if cfg.MockMode {
			cloner = &MockCloner{}
		} else {
			cloner = CloudSQLAdminCloner{}
		}
	}
	m := &Manager{
		cfg:       cfg,
		cloner:    cloner,
		sandboxes: make(map[string]*Instance),
		stopCh:    make(chan struct{}),
	}
	m.wg.Add(1)
	go m.reaperLoop()
	return m
}

// Create provisions an ephemeral PITR clone of the configured source Cloud SQL instance.
func (m *Manager) Create(ctx context.Context, createdBy, pointInTime string, ttl time.Duration) (*Instance, error) {
	if !m.cfg.Enabled {
		return nil, ErrSandboxDisabled
	}
	if ttl <= 0 {
		ttl = m.cfg.DefaultTTL
	}
	if ttl > m.cfg.MaxTTL {
		ttl = m.cfg.MaxTTL
	}

	m.mu.Lock()
	active := 0
	for _, s := range m.sandboxes {
		if s.Status != "deleted" {
			active++
		}
	}
	if active >= m.cfg.MaxActive {
		m.mu.Unlock()
		return nil, ErrSandboxCapacity
	}
	m.mu.Unlock()

	var rb [4]byte
	_, _ = rand.Read(rb[:])
	suffix := hex.EncodeToString(rb[:])
	id := "sbx_" + suffix
	cloneName := fmt.Sprintf("%s-sbx-%s", sanitizeInstancePrefix(m.cfg.SourceInstance), suffix)

	opName, err := m.cloner.Clone(ctx, m.cfg.Project, m.cfg.SourceInstance, cloneName, pointInTime)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	inst := &Instance{
		ID:             id,
		Project:        m.cfg.Project,
		SourceInstance: m.cfg.SourceInstance,
		CloneName:      cloneName,
		PointInTime:    pointInTime,
		CreatedBy:      createdBy,
		Status:         "ready",
		OperationName:  opName,
		CreatedAt:      now,
		ExpiresAt:      now.Add(ttl),
	}
	m.mu.Lock()
	m.sandboxes[id] = inst
	cp := *inst
	m.mu.Unlock()
	return &cp, nil
}

// List returns tracked sandboxes newest-first.
func (m *Manager) List() []*Instance {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Instance, 0, len(m.sandboxes))
	for _, s := range m.sandboxes {
		cp := *s
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Delete destroys a sandbox Cloud SQL clone immediately.
func (m *Manager) Delete(ctx context.Context, id string) (*Instance, error) {
	m.mu.Lock()
	inst, ok := m.sandboxes[id]
	if !ok {
		m.mu.Unlock()
		return nil, ErrSandboxNotFound
	}
	cloneName := inst.CloneName
	project := inst.Project
	inst.Status = "deleted"
	cp := *inst
	m.mu.Unlock()

	if err := m.cloner.Delete(ctx, project, cloneName); err != nil {
		return nil, err
	}
	return &cp, nil
}

// Close stops the background TTL reaper.
func (m *Manager) Close() {
	close(m.stopCh)
	m.wg.Wait()
}

func (m *Manager) reaperLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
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
	var expired []*Instance
	m.mu.Lock()
	for _, s := range m.sandboxes {
		if s.Status != "deleted" && now.After(s.ExpiresAt) {
			s.Status = "deleted"
			cp := *s
			expired = append(expired, &cp)
		}
	}
	m.mu.Unlock()
	for _, s := range expired {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = m.cloner.Delete(ctx, s.Project, s.CloneName)
		cancel()
	}
}

func sanitizeInstancePrefix(src string) string {
	s := strings.ToLower(strings.TrimSpace(src))
	if s == "" {
		return "cloudsql"
	}
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}
