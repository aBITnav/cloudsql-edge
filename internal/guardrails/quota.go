package guardrails

import (
	"fmt"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

type quotaWindow struct {
	costWindowStart time.Time
	costUsed        float64
	rowWindowStart  time.Time
	rowsUsed        int64
}

// QuotaTracker enforces cumulative per-principal database work budgets
// (EXPLAIN cost units per minute & rows scanned per hour) to stop agent runaway loops.
type QuotaTracker struct {
	cfg     config.QuotaConfig
	nowFunc func() time.Time

	mu      sync.Mutex
	windows map[string]*quotaWindow
}

// NewQuotaTracker creates a cumulative agent work quota tracker.
func NewQuotaTracker(cfg config.QuotaConfig) *QuotaTracker {
	return &QuotaTracker{
		cfg:     cfg,
		nowFunc: time.Now,
		windows: make(map[string]*quotaWindow),
	}
}

// CheckAndConsumeCost checks if adding explainCost exceeds the 1-minute cost budget for principal.
func (q *QuotaTracker) CheckAndConsumeCost(principal string, explainCost float64) *PolicyError {
	if !q.cfg.Enabled || q.cfg.MaxExplainCostPerMin <= 0 || explainCost <= 0 {
		return nil
	}
	now := q.nowFunc().UTC()
	q.mu.Lock()
	defer q.mu.Unlock()
	w := q.getWindowLocked(principal, now)
	if now.Sub(w.costWindowStart) >= time.Minute {
		w.costWindowStart = now
		w.costUsed = 0
	}
	if w.costUsed+explainCost > q.cfg.MaxExplainCostPerMin {
		return &PolicyError{
			Code:    "AGENT_QUOTA_EXCEEDED",
			Message: fmt.Sprintf("1-minute query cost quota exceeded for %q (used %.1f + %.1f > limit %.1f)", principal, w.costUsed, explainCost, q.cfg.MaxExplainCostPerMin),
			Hint:    "Wait for the 1-minute cost window to reset, narrow query predicates, or request a higher quota.",
		}
	}
	w.costUsed += explainCost
	return nil
}

// CheckAndConsumeRows checks if adding rows exceeds the 1-hour row budget for principal.
func (q *QuotaTracker) CheckAndConsumeRows(principal string, rows int64) *PolicyError {
	if !q.cfg.Enabled || q.cfg.MaxRowsPerHour <= 0 {
		return nil
	}
	now := q.nowFunc().UTC()
	q.mu.Lock()
	defer q.mu.Unlock()
	w := q.getWindowLocked(principal, now)
	if now.Sub(w.rowWindowStart) >= time.Hour {
		w.rowWindowStart = now
		w.rowsUsed = 0
	}
	if w.rowsUsed+rows > q.cfg.MaxRowsPerHour {
		return &PolicyError{
			Code:    "AGENT_QUOTA_EXCEEDED",
			Message: fmt.Sprintf("1-hour row-scan quota exceeded for %q (used %d + %d > limit %d)", principal, w.rowsUsed, rows, q.cfg.MaxRowsPerHour),
			Hint:    "Use SQL aggregations (GROUP BY / COUNT) or smaller LIMIT clauses, or wait for the hourly budget reset.",
		}
	}
	w.rowsUsed += rows
	return nil
}

// CheckPreFlight verifies the principal has remaining row/cost headroom before executing a query.
func (q *QuotaTracker) CheckPreFlight(principal string) *PolicyError {
	if !q.cfg.Enabled {
		return nil
	}
	now := q.nowFunc().UTC()
	q.mu.Lock()
	defer q.mu.Unlock()
	w := q.getWindowLocked(principal, now)
	if q.cfg.MaxRowsPerHour > 0 && now.Sub(w.rowWindowStart) < time.Hour && w.rowsUsed >= q.cfg.MaxRowsPerHour {
		return &PolicyError{
			Code:    "AGENT_QUOTA_EXCEEDED",
			Message: fmt.Sprintf("1-hour row-scan quota already exhausted for %q (%d / %d rows)", principal, w.rowsUsed, q.cfg.MaxRowsPerHour),
			Hint:    "Wait for the hourly budget window to reset before running further queries.",
		}
	}
	if q.cfg.MaxExplainCostPerMin > 0 && now.Sub(w.costWindowStart) < time.Minute && w.costUsed >= q.cfg.MaxExplainCostPerMin {
		return &PolicyError{
			Code:    "AGENT_QUOTA_EXCEEDED",
			Message: fmt.Sprintf("1-minute explain cost quota already exhausted for %q (%.1f / %.1f)", principal, w.costUsed, q.cfg.MaxExplainCostPerMin),
			Hint:    "Back off for 60 seconds before issuing additional queries.",
		}
	}
	return nil
}

func (q *QuotaTracker) getWindowLocked(principal string, now time.Time) *quotaWindow {
	w, ok := q.windows[principal]
	if !ok {
		w = &quotaWindow{costWindowStart: now, rowWindowStart: now}
		q.windows[principal] = w
	}
	return w
}
