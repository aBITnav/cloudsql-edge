package db

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"
)

// ReplicaNode represents one member of a multi-read-replica pool with EWMA latency & health tracking.
type ReplicaNode struct {
	Name              string
	Engine            Engine
	mu                sync.Mutex
	ewmaLatencyMS     float64
	consecutiveErrors int
	unhealthyUntil    time.Time
}

// ReplicaPoolStatus summarizes health and lag telemetry for a replica pool member.
type ReplicaPoolStatus struct {
	Name              string  `json:"name"`
	Healthy           bool    `json:"healthy"`
	EWMALatencyMS     float64 `json:"ewma_latency_ms"`
	ConsecutiveErrors int     `json:"consecutive_errors"`
}

// ReplicaPool load-balances read-safe queries across N Cloud SQL read replicas using
// live ReplicaLagMS + EWMA latency scoring and automatic circuit breaking.
type ReplicaPool struct {
	mu    sync.RWMutex
	nodes []*ReplicaNode
}

// NewReplicaPool creates a multi-replica pool.
func NewReplicaPool() *ReplicaPool {
	return &ReplicaPool{}
}

// Add registers a named read-replica Engine into the pool.
func (p *ReplicaPool) Add(name string, eng Engine) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nodes = append(p.nodes, &ReplicaNode{Name: name, Engine: eng, ewmaLatencyMS: 5.0})
}

// Len returns the number of registered read replicas.
func (p *ReplicaPool) Len() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.nodes)
}

// Select chooses the healthiest replica with lowest (lagMS + ewmaLatencyMS) below maxLagMS.
// Returns nil if all replicas are unhealthy or exceed maxLagMS (signaling primary fallback).
func (p *ReplicaPool) Select(ctx context.Context, maxLagMS int64) (*ReplicaNode, string) {
	p.mu.RLock()
	nodes := append([]*ReplicaNode(nil), p.nodes...)
	p.mu.RUnlock()
	if len(nodes) == 0 {
		return nil, "no_replica_pool"
	}

	now := time.Now()
	var best *ReplicaNode
	bestScore := math.MaxFloat64
	var bestLag int64

	for _, n := range nodes {
		n.mu.Lock()
		unhealthy := now.Before(n.unhealthyUntil)
		ewma := n.ewmaLatencyMS
		n.mu.Unlock()
		if unhealthy {
			continue
		}

		var lagMS int64
		if lr, ok := n.Engine.(LagReporter); ok {
			lagCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
			l, err := lr.ReplicaLagMS(lagCtx)
			cancel()
			if err != nil {
				n.RecordResult(0, err)
				continue
			}
			lagMS = l
			if maxLagMS > 0 && lagMS > maxLagMS {
				continue
			}
		}

		score := float64(lagMS) + ewma
		if score < bestScore {
			bestScore = score
			best = n
			bestLag = lagMS
		}
	}

	if best == nil {
		return nil, "replica_pool_lag_or_unhealthy_fallback"
	}
	return best, fmt.Sprintf("replica_pool:%s(lag=%dms)", best.Name, bestLag)
}

// RecordResult updates EWMA latency and error-breaker state for a replica node.
func (n *ReplicaNode) RecordResult(dur time.Duration, err error) {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if err != nil {
		n.consecutiveErrors++
		if n.consecutiveErrors >= 3 {
			n.unhealthyUntil = time.Now().Add(15 * time.Second)
		}
		return
	}
	n.consecutiveErrors = 0
	ms := float64(dur.Microseconds()) / 1000.0
	if ms > 0 {
		n.ewmaLatencyMS = 0.7*n.ewmaLatencyMS + 0.3*ms
	}
}

// Status returns a snapshot of all replica nodes for observability.
func (p *ReplicaPool) Status() []ReplicaPoolStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	out := make([]ReplicaPoolStatus, 0, len(p.nodes))
	for _, n := range p.nodes {
		n.mu.Lock()
		out = append(out, ReplicaPoolStatus{
			Name:              n.Name,
			Healthy:           !now.Before(n.unhealthyUntil),
			EWMALatencyMS:     n.ewmaLatencyMS,
			ConsecutiveErrors: n.consecutiveErrors,
		})
		n.mu.Unlock()
	}
	return out
}

// Close closes all replica engines.
func (p *ReplicaPool) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, n := range p.nodes {
		_ = n.Engine.Close()
	}
	return nil
}
