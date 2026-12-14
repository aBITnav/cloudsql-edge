package realtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

var (
	ErrRealtimeDisabled   = errors.New("realtime SSE event streaming is disabled")
	ErrChannelNotAllowed  = errors.New("requested realtime channel is not allowed")
	ErrSubscriberCapacity = errors.New("maximum realtime SSE subscribers reached")
)

// Message represents a single realtime notification delivered over SSE.
type Message struct {
	ID        string    `json:"id"`
	Channel   string    `json:"channel"`
	Tenant    string    `json:"tenant,omitempty"`
	Payload   any       `json:"payload"`
	Timestamp time.Time `json:"timestamp"`
}

type subscriber struct {
	tenant string
	ch     chan Message
}

// Broker fans out Cloud SQL Postgres LISTEN/NOTIFY events or API-published events to SSE clients.
type Broker struct {
	cfg config.RealtimeConfig

	mu          sync.RWMutex
	subsByChan  map[string]map[*subscriber]struct{}
	totalSubs   int
	seq         int64
}

// NewBroker constructs a realtime fan-out Broker.
func NewBroker(cfg config.RealtimeConfig) *Broker {
	if cfg.MaxSubscribers <= 0 {
		cfg.MaxSubscribers = 256
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 20 * time.Second
	}
	return &Broker{
		cfg:        cfg,
		subsByChan: make(map[string]map[*subscriber]struct{}),
	}
}

// Subscribe registers a tenant-scoped SSE listener for channel and returns a receive channel + unsubscribe func.
func (b *Broker) Subscribe(channel, tenant string) (<-chan Message, func(), error) {
	if !b.cfg.Enabled {
		return nil, nil, ErrRealtimeDisabled
	}
	if !b.isChannelAllowed(channel) {
		return nil, nil, fmt.Errorf("%w: %q", ErrChannelNotAllowed, channel)
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.totalSubs >= b.cfg.MaxSubscribers {
		return nil, nil, ErrSubscriberCapacity
	}
	sub := &subscriber{
		tenant: tenant,
		ch:     make(chan Message, 32),
	}
	if b.subsByChan[channel] == nil {
		b.subsByChan[channel] = make(map[*subscriber]struct{})
	}
	b.subsByChan[channel][sub] = struct{}{}
	b.totalSubs++

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			if m, ok := b.subsByChan[channel]; ok {
				if _, exists := m[sub]; exists {
					delete(m, sub)
					b.totalSubs--
					if len(m) == 0 {
						delete(b.subsByChan, channel)
					}
				}
			}
			close(sub.ch)
			b.mu.Unlock()
		})
	}
	return sub.ch, unsub, nil
}

// Publish delivers a message to all matching subscribers on channel (respecting tenant isolation).
func (b *Broker) Publish(channel, tenant string, payload any) (Message, int) {
	b.mu.Lock()
	b.seq++
	msg := Message{
		ID:        fmt.Sprintf("evt_%d", b.seq),
		Channel:   channel,
		Tenant:    tenant,
		Payload:   payload,
		Timestamp: time.Now().UTC(),
	}
	var targets []*subscriber
	for sub := range b.subsByChan[channel] {
		if tenant != "" && sub.tenant != "" && sub.tenant != tenant {
			continue
		}
		targets = append(targets, sub)
	}
	b.mu.Unlock()

	delivered := 0
	for _, sub := range targets {
		select {
		case sub.ch <- msg:
			delivered++
		default:
			// Slow consumer: drop newest rather than blocking publisher.
		}
	}
	return msg, delivered
}

// FormatSSE serializes a Message into standard Server-Sent Events wire format.
func FormatSSE(msg Message) string {
	b, _ := json.Marshal(msg)
	return fmt.Sprintf("id: %s\nevent: %s\ndata: %s\n\n", msg.ID, msg.Channel, string(b))
}

// HeartbeatInterval returns the configured SSE keepalive period.
func (b *Broker) HeartbeatInterval() time.Duration { return b.cfg.HeartbeatInterval }

// SubscriberCount reports active SSE listeners for observability.
func (b *Broker) SubscriberCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.totalSubs
}

func (b *Broker) isChannelAllowed(ch string) bool {
	ch = strings.TrimSpace(ch)
	if ch == "" || len(ch) > 64 {
		return false
	}
	for i := 0; i < len(ch); i++ {
		c := ch[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ':'
		if !ok {
			return false
		}
	}
	if len(b.cfg.AllowedChannels) == 0 {
		return true
	}
	return slices.Contains(b.cfg.AllowedChannels, ch)
}

// Unused guard for future pgx LISTEN/NOTIFY bridge extensions.
var _ context.Context
