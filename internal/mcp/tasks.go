package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"
)

var (
	ErrTaskNotFound  = errors.New("mcp task not found")
	ErrTaskForbidden = errors.New("mcp task belongs to another principal")
)

// TaskStatus represents the lifecycle state of an MCP 2026 asynchronous task.
type TaskStatus string

const (
	TaskQueued    TaskStatus = "queued"
	TaskRunning   TaskStatus = "running"
	TaskCompleted TaskStatus = "completed"
	TaskFailed    TaskStatus = "failed"
	TaskCancelled TaskStatus = "cancelled"
)

// Task tracks a long-running MCP tool execution (e.g. heavy analytical query or PITR sandbox clone).
type Task struct {
	ID          string          `json:"task_id"`
	ToolName    string          `json:"tool_name"`
	Owner       string          `json:"owner"`
	Status      TaskStatus      `json:"status"`
	ProgressPct int             `json:"progress_pct"`
	Message     string          `json:"message,omitempty"`
	Result      *toolCallResult `json:"result,omitempty"`
	Error       string          `json:"error,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
	CompletedAt *time.Time      `json:"completed_at,omitempty"`

	cancel context.CancelFunc
}

// TaskManager manages durable async MCP tasks with principal isolation and cancellation.
type TaskManager struct {
	mu      sync.RWMutex
	tasks   map[string]*Task
	maxKeep int
}

// NewTaskManager creates a bounded in-memory MCP TaskManager.
func NewTaskManager(maxKeep int) *TaskManager {
	if maxKeep <= 0 {
		maxKeep = 256
	}
	return &TaskManager{
		tasks:   make(map[string]*Task),
		maxKeep: maxKeep,
	}
}

// Submit launches fn asynchronously under a cancellable background context and returns the initial Task handle.
func (tm *TaskManager) Submit(owner, toolName string, fn func(ctx context.Context) toolCallResult) *Task {
	var rb [6]byte
	_, _ = rand.Read(rb[:])
	id := "task_" + hex.EncodeToString(rb[:])

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	now := time.Now().UTC()
	task := &Task{
		ID:          id,
		ToolName:    toolName,
		Owner:       owner,
		Status:      TaskQueued,
		ProgressPct: 0,
		Message:     "queued for asynchronous execution",
		CreatedAt:   now,
		UpdatedAt:   now,
		cancel:      cancel,
	}

	tm.mu.Lock()
	if len(tm.tasks) >= tm.maxKeep {
		tm.evictOldestLocked()
	}
	tm.tasks[id] = task
	snap := cloneTask(task)
	tm.mu.Unlock()

	go func() {
		defer cancel()
		tm.mu.Lock()
		if task.Status == TaskCancelled {
			tm.mu.Unlock()
			return
		}
		task.Status = TaskRunning
		task.ProgressPct = 25
		task.Message = "executing tool"
		task.UpdatedAt = time.Now().UTC()
		tm.mu.Unlock()

		res := fn(ctx)

		tm.mu.Lock()
		defer tm.mu.Unlock()
		doneAt := time.Now().UTC()
		if task.Status == TaskCancelled || ctx.Err() == context.Canceled {
			task.Status = TaskCancelled
			task.UpdatedAt = doneAt
			task.CompletedAt = &doneAt
			return
		}
		resCopy := res
		task.Result = &resCopy
		task.ProgressPct = 100
		task.UpdatedAt = doneAt
		task.CompletedAt = &doneAt
		if res.IsError {
			task.Status = TaskFailed
			task.Message = "tool returned error"
			if len(res.Content) > 0 {
				task.Error = res.Content[0].Text
			}
		} else {
			task.Status = TaskCompleted
			task.Message = "completed"
		}
	}()

	return snap
}

// Get returns a task snapshot if owned by requester (or requester is empty/admin).
func (tm *TaskManager) Get(id, owner string, isAdmin bool) (*Task, error) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	t, ok := tm.tasks[id]
	if !ok {
		return nil, ErrTaskNotFound
	}
	if !isAdmin && owner != "" && t.Owner != owner {
		return nil, ErrTaskForbidden
	}
	return cloneTask(t), nil
}

// List returns tasks owned by owner newest-first (all tasks if isAdmin).
func (tm *TaskManager) List(owner string, isAdmin bool) []*Task {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	out := make([]*Task, 0, len(tm.tasks))
	for _, t := range tm.tasks {
		if !isAdmin && owner != "" && t.Owner != owner {
			continue
		}
		out = append(out, cloneTask(t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Cancel terminates a queued or running task owned by owner.
func (tm *TaskManager) Cancel(id, owner string, isAdmin bool) (*Task, error) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	t, ok := tm.tasks[id]
	if !ok {
		return nil, ErrTaskNotFound
	}
	if !isAdmin && owner != "" && t.Owner != owner {
		return nil, ErrTaskForbidden
	}
	if t.Status == TaskQueued || t.Status == TaskRunning {
		now := time.Now().UTC()
		t.Status = TaskCancelled
		t.Message = "cancelled by caller"
		t.UpdatedAt = now
		t.CompletedAt = &now
		if t.cancel != nil {
			t.cancel()
		}
	}
	return cloneTask(t), nil
}

func (tm *TaskManager) evictOldestLocked() {
	var oldestID string
	var oldestAt time.Time
	for id, t := range tm.tasks {
		if t.Status == TaskQueued || t.Status == TaskRunning {
			continue
		}
		if oldestID == "" || t.CreatedAt.Before(oldestAt) {
			oldestID = id
			oldestAt = t.CreatedAt
		}
	}
	if oldestID != "" {
		delete(tm.tasks, oldestID)
	}
}

func cloneTask(t *Task) *Task {
	cp := *t
	cp.cancel = nil
	if t.CompletedAt != nil {
		ts := *t.CompletedAt
		cp.CompletedAt = &ts
	}
	if t.Result != nil {
		r := *t.Result
		cp.Result = &r
	}
	return &cp
}
