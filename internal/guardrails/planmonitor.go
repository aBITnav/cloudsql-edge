package guardrails

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// PlanSnapshot captures a normalized EXPLAIN plan summary for a SQL fingerprint.
type PlanSnapshot struct {
	FingerprintID string    `json:"fingerprint_id"`
	SQLTemplate   string    `json:"sql_template"`
	TotalCost     float64   `json:"total_cost"`
	PlanRows      int64     `json:"plan_rows"`
	HasSeqScan    bool      `json:"has_seq_scan"`
	ScanType      string    `json:"scan_type"`
	RecordedAt    time.Time `json:"recorded_at"`
}

// PlanRegression describes a detected EXPLAIN plan degradation relative to the recorded baseline.
type PlanRegression struct {
	FingerprintID string       `json:"fingerprint_id"`
	SQLTemplate   string       `json:"sql_template"`
	Severity      string       `json:"severity"` // "warn" | "critical"
	Reason        string       `json:"reason"`
	CostRatio     float64      `json:"cost_ratio"`
	Baseline      PlanSnapshot `json:"baseline"`
	Current       PlanSnapshot `json:"current"`
	DetectedAt    time.Time    `json:"detected_at"`
}

// PlanMonitor tracks baseline EXPLAIN plans per SQL fingerprint and detects plan/cost regressions.
type PlanMonitor struct {
	cfg config.PlanMonitorConfig

	mu          sync.RWMutex
	baselines   map[string]PlanSnapshot
	regressions map[string]PlanRegression
}

// NewPlanMonitor creates a PlanMonitor from config.
func NewPlanMonitor(cfg config.PlanMonitorConfig) *PlanMonitor {
	if cfg.CostRegressionFactor <= 1.0 {
		cfg.CostRegressionFactor = 2.5
	}
	return &PlanMonitor{
		cfg:         cfg,
		baselines:   make(map[string]PlanSnapshot),
		regressions: make(map[string]PlanRegression),
	}
}

// LoadBaselines seeds golden plan snapshots (e.g. from CI baseline JSON).
func (pm *PlanMonitor) LoadBaselines(snaps []PlanSnapshot) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	for _, s := range snaps {
		if s.FingerprintID != "" {
			pm.baselines[s.FingerprintID] = s
		}
	}
}

// Observe compares an EXPLAIN plan summary against the fingerprint's baseline (establishing one on first sight)
// and returns a PlanRegression if a significant degradation occurred.
func (pm *PlanMonitor) Observe(fpID, sqlTemplate string, totalCost float64, planRows int64, hasSeqScan bool, scanType string) *PlanRegression {
	if !pm.cfg.Enabled || fpID == "" {
		return nil
	}
	if scanType == "" {
		if hasSeqScan {
			scanType = "Seq Scan"
		} else {
			scanType = "Index Scan"
		}
	}
	cur := PlanSnapshot{
		FingerprintID: fpID,
		SQLTemplate:   sqlTemplate,
		TotalCost:     totalCost,
		PlanRows:      planRows,
		HasSeqScan:    hasSeqScan,
		ScanType:      scanType,
		RecordedAt:    time.Now().UTC(),
	}

	pm.mu.Lock()
	defer pm.mu.Unlock()
	base, exists := pm.baselines[fpID]
	if !exists {
		pm.baselines[fpID] = cur
		return nil
	}

	var reasons []string
	severity := "warn"
	ratio := 1.0
	if base.TotalCost > 0 {
		ratio = cur.TotalCost / base.TotalCost
	}
	if base.TotalCost > 0 && ratio >= pm.cfg.CostRegressionFactor {
		reasons = append(reasons, fmt.Sprintf("plan cost spiked %.2fx (%.1f -> %.1f)", ratio, base.TotalCost, cur.TotalCost))
		if ratio >= pm.cfg.CostRegressionFactor*2 {
			severity = "critical"
		}
	}
	if pm.cfg.AlertOnSeqScanRegress && !base.HasSeqScan && cur.HasSeqScan {
		reasons = append(reasons, fmt.Sprintf("scan regressed from %s to Seq Scan", base.ScanType))
		severity = "critical"
	}

	if len(reasons) == 0 {
		return nil
	}
	reg := PlanRegression{
		FingerprintID: fpID,
		SQLTemplate:   sqlTemplate,
		Severity:      severity,
		Reason:        strings.Join(reasons, "; "),
		CostRatio:     ratio,
		Baseline:      base,
		Current:       cur,
		DetectedAt:    cur.RecordedAt,
	}
	pm.regressions[fpID] = reg
	cp := reg
	return &cp
}

// Regressions returns all detected plan regressions newest-first.
func (pm *PlanMonitor) Regressions() []PlanRegression {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	out := make([]PlanRegression, 0, len(pm.regressions))
	for _, r := range pm.regressions {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DetectedAt.After(out[j].DetectedAt) })
	return out
}

// Baselines returns recorded baseline plan snapshots sorted by FingerprintID.
func (pm *PlanMonitor) Baselines() []PlanSnapshot {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	out := make([]PlanSnapshot, 0, len(pm.baselines))
	for _, b := range pm.baselines {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FingerprintID < out[j].FingerprintID })
	return out
}
