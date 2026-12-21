package guardrails

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/sharedstate"
)

// TripwireAlert records a behavioral anomaly or suspected data-exfiltration trigger.
type TripwireAlert struct {
	Subject     string    `json:"subject"`
	Tenant      string    `json:"tenant,omitempty"`
	Reason      string    `json:"reason"`
	Action      string    `json:"action"` // "quarantine" | "downgrade_readonly"
	TriggeredAt time.Time `json:"triggered_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type principalBehavior struct {
	denials       []time.Time
	piiEvents     []timedCount
	rowEvents     []timedCount
	quarantineEnd time.Time
	action        string
	reason        string
}

type timedCount struct {
	at    time.Time
	count int64
}

// Tripwire is a Behavioral Anomaly & Data-Exfiltration Agent Firewall.
// It detects prompt-injected or compromised agents repeatedly probing blocked guardrails,
// scraping large volumes of PII, or exfiltrating excessive rows within a sliding window,
// and automatically quarantines them or downgrades them to read-only.
type Tripwire struct {
	cfg     config.TripwireConfig
	mu      sync.Mutex
	state   map[string]*principalBehavior
	alerts  []TripwireAlert
	store   sharedstate.Store
	nowFunc func() time.Time
}

type sharedQuarantine struct {
	Subject   string    `json:"subject"`
	Action    string    `json:"action"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SetSharedStore attaches a shared state backend (e.g. Redis/Valkey) so denial/PII/row
// counters and quarantine decisions are enforced consistently across replicas.
func (t *Tripwire) SetSharedStore(store sharedstate.Store) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.store = store
}

// NewTripwire constructs a Tripwire firewall from config.
func NewTripwire(cfg config.TripwireConfig) *Tripwire {
	if cfg.Window <= 0 {
		cfg.Window = 60 * time.Second
	}
	if cfg.MaxGuardrailDenials <= 0 {
		cfg.MaxGuardrailDenials = 3
	}
	if cfg.MaxPIIRedactions <= 0 {
		cfg.MaxPIIRedactions = 250
	}
	if cfg.MaxRowsExtracted <= 0 {
		cfg.MaxRowsExtracted = 50000
	}
	if cfg.QuarantineTTL <= 0 {
		cfg.QuarantineTTL = 15 * time.Minute
	}
	if strings.TrimSpace(cfg.Action) == "" {
		cfg.Action = "quarantine"
	}
	return &Tripwire{
		cfg:     cfg,
		state:   make(map[string]*principalBehavior),
		alerts:  make([]TripwireAlert, 0, 64),
		nowFunc: time.Now,
	}
}

func (t *Tripwire) Enabled() bool { return t != nil && t.cfg.Enabled }

// Check evaluates whether a principal is currently quarantined or downgraded to read-only.
func (t *Tripwire) Check(subject string) (blocked bool, downgradeReadOnly bool, reason string) {
	if !t.Enabled() || subject == "" {
		return false, false, ""
	}
	t.mu.Lock()
	store := t.store
	t.mu.Unlock()
	if store != nil && store.Shared() {
		raw, ok, err := store.Get(context.Background(), "tw:q:"+subject)
		if err != nil {
			// Fail closed if shared quarantine store is unreachable.
			return true, false, "tripwire shared state unreachable"
		}
		if ok {
			var q sharedQuarantine
			if json.Unmarshal([]byte(raw), &q) == nil && t.nowFunc().Before(q.ExpiresAt) {
				if strings.EqualFold(q.Action, "downgrade_readonly") {
					return false, true, q.Reason
				}
				return true, false, q.Reason
			}
		}
		return false, false, ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	pb := t.state[subject]
	if pb == nil || pb.quarantineEnd.IsZero() {
		return false, false, ""
	}
	if t.nowFunc().After(pb.quarantineEnd) {
		pb.quarantineEnd = time.Time{}
		pb.reason = ""
		pb.action = ""
		return false, false, ""
	}
	if strings.EqualFold(pb.action, "downgrade_readonly") {
		return false, true, pb.reason
	}
	return true, false, pb.reason
}

// RecordDenial records a security/guardrail block (SQL policy, cross-tenant KV/DocStore, ABAC deny)
// and trips the firewall if denials exceed cfg.MaxGuardrailDenials within cfg.Window.
func (t *Tripwire) RecordDenial(subject, tenant, code string) *TripwireAlert {
	if !t.Enabled() || subject == "" {
		return nil
	}
	t.mu.Lock()
	store := t.store
	t.mu.Unlock()
	if store != nil && store.Shared() {
		now := t.nowFunc()
		n, err := store.IncrBy(context.Background(), "tw:den:"+subject, 1, t.cfg.Window)
		if err == nil && int(n) >= t.cfg.MaxGuardrailDenials {
			return t.tripShared(store, subject, tenant, fmt.Sprintf("%d security/guardrail denials within %s (latest: %s)", n, t.cfg.Window, code), now)
		}
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowFunc()
	pb := t.getOrCreate(subject)
	cutoff := now.Add(-t.cfg.Window)
	pb.denials = pruneTimes(pb.denials, cutoff)
	pb.denials = append(pb.denials, now)
	if len(pb.denials) >= t.cfg.MaxGuardrailDenials {
		return t.tripLocked(pb, subject, tenant, fmt.Sprintf("%d security/guardrail denials within %s (latest: %s)", len(pb.denials), t.cfg.Window, code), now)
	}
	return nil
}

// RecordActivity records PII redaction volume and rows returned for a principal,
// tripping the exfiltration firewall if thresholds are exceeded within cfg.Window.
func (t *Tripwire) RecordActivity(subject, tenant string, rowsReturned int64, piiRedacted int) *TripwireAlert {
	if !t.Enabled() || subject == "" {
		return nil
	}
	t.mu.Lock()
	store := t.store
	t.mu.Unlock()
	if store != nil && store.Shared() {
		now := t.nowFunc()
		if piiRedacted > 0 {
			piiSum, err := store.IncrBy(context.Background(), "tw:pii:"+subject, int64(piiRedacted), t.cfg.Window)
			if err == nil && int(piiSum) >= t.cfg.MaxPIIRedactions {
				return t.tripShared(store, subject, tenant, fmt.Sprintf("%d PII cells touched/redacted within %s (suspected PII scraping)", piiSum, t.cfg.Window), now)
			}
		}
		if rowsReturned > 0 {
			rowSum, err := store.IncrBy(context.Background(), "tw:row:"+subject, rowsReturned, t.cfg.Window)
			if err == nil && rowSum >= t.cfg.MaxRowsExtracted {
				return t.tripShared(store, subject, tenant, fmt.Sprintf("%d rows extracted within %s (suspected bulk exfiltration)", rowSum, t.cfg.Window), now)
			}
		}
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowFunc()
	pb := t.getOrCreate(subject)
	cutoff := now.Add(-t.cfg.Window)

	if piiRedacted > 0 {
		pb.piiEvents = pruneCounts(pb.piiEvents, cutoff)
		pb.piiEvents = append(pb.piiEvents, timedCount{at: now, count: int64(piiRedacted)})
		var piiSum int64
		for _, e := range pb.piiEvents {
			piiSum += e.count
		}
		if int(piiSum) >= t.cfg.MaxPIIRedactions {
			return t.tripLocked(pb, subject, tenant, fmt.Sprintf("%d PII cells touched/redacted within %s (suspected PII scraping)", piiSum, t.cfg.Window), now)
		}
	}
	if rowsReturned > 0 {
		pb.rowEvents = pruneCounts(pb.rowEvents, cutoff)
		pb.rowEvents = append(pb.rowEvents, timedCount{at: now, count: rowsReturned})
		var rowSum int64
		for _, e := range pb.rowEvents {
			rowSum += e.count
		}
		if rowSum >= t.cfg.MaxRowsExtracted {
			return t.tripLocked(pb, subject, tenant, fmt.Sprintf("%d rows extracted within %s (suspected bulk exfiltration)", rowSum, t.cfg.Window), now)
		}
	}
	return nil
}

// Unblock releases a quarantined/downgraded principal immediately (admin action).
func (t *Tripwire) Unblock(subject string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	store := t.store
	t.mu.Unlock()
	if store != nil && store.Shared() {
		_, existed, _ := store.Get(context.Background(), "tw:q:"+subject)
		_ = store.Del(context.Background(), "tw:q:"+subject, "tw:den:"+subject, "tw:pii:"+subject, "tw:row:"+subject)
		return existed
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	pb, ok := t.state[subject]
	if !ok {
		return false
	}
	pb.quarantineEnd = time.Time{}
	pb.reason = ""
	pb.action = ""
	pb.denials = nil
	pb.piiEvents = nil
	pb.rowEvents = nil
	return true
}

func (t *Tripwire) tripShared(store sharedstate.Store, subject, tenant, reason string, now time.Time) *TripwireAlert {
	exp := now.Add(t.cfg.QuarantineTTL).UTC()
	q := sharedQuarantine{Subject: subject, Action: t.cfg.Action, Reason: reason, ExpiresAt: exp}
	if b, err := json.Marshal(q); err == nil {
		_ = store.Set(context.Background(), "tw:q:"+subject, string(b), t.cfg.QuarantineTTL)
	}
	alert := TripwireAlert{
		Subject:     subject,
		Tenant:      tenant,
		Reason:      reason,
		Action:      t.cfg.Action,
		TriggeredAt: now.UTC(),
		ExpiresAt:   exp,
	}
	t.mu.Lock()
	t.alerts = append(t.alerts, alert)
	if len(t.alerts) > 200 {
		t.alerts = t.alerts[len(t.alerts)-200:]
	}
	t.mu.Unlock()
	return &alert
}

// Status returns active quarantined principals and recent behavioral alerts.
func (t *Tripwire) Status() map[string]any {
	if t == nil {
		return map[string]any{"enabled": false, "quarantined": []any{}, "alerts": []any{}}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowFunc()
	quarantined := make([]map[string]any, 0)
	for sub, pb := range t.state {
		if !pb.quarantineEnd.IsZero() && now.Before(pb.quarantineEnd) {
			quarantined = append(quarantined, map[string]any{
				"subject":    sub,
				"action":     pb.action,
				"reason":     pb.reason,
				"expires_at": pb.quarantineEnd.UTC(),
			})
		}
	}
	alerts := append([]TripwireAlert(nil), t.alerts...)
	return map[string]any{
		"enabled":     t.cfg.Enabled,
		"action":      t.cfg.Action,
		"quarantined": quarantined,
		"alerts":      alerts,
	}
}

func (t *Tripwire) getOrCreate(subject string) *principalBehavior {
	pb := t.state[subject]
	if pb == nil {
		pb = &principalBehavior{}
		t.state[subject] = pb
	}
	return pb
}

func (t *Tripwire) tripLocked(pb *principalBehavior, subject, tenant, reason string, now time.Time) *TripwireAlert {
	pb.quarantineEnd = now.Add(t.cfg.QuarantineTTL)
	pb.action = t.cfg.Action
	pb.reason = reason
	alert := TripwireAlert{
		Subject:     subject,
		Tenant:      tenant,
		Reason:      reason,
		Action:      t.cfg.Action,
		TriggeredAt: now.UTC(),
		ExpiresAt:   pb.quarantineEnd.UTC(),
	}
	t.alerts = append(t.alerts, alert)
	if len(t.alerts) > 200 {
		t.alerts = t.alerts[len(t.alerts)-200:]
	}
	return &alert
}

func pruneTimes(in []time.Time, cutoff time.Time) []time.Time {
	out := in[:0]
	for _, ts := range in {
		if ts.After(cutoff) {
			out = append(out, ts)
		}
	}
	return out
}

func pruneCounts(in []timedCount, cutoff time.Time) []timedCount {
	out := in[:0]
	for _, tc := range in {
		if tc.at.After(cutoff) {
			out = append(out, tc)
		}
	}
	return out
}
