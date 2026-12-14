package realtime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/gcp"
	"github.com/jackc/pgx/v5"
)

// CDCEvent represents a normalized database row change captured from Postgres LISTEN/NOTIFY or WAL outbox.
type CDCEvent struct {
	Channel   string         `json:"channel"`
	Table     string         `json:"table,omitempty"`
	Operation string         `json:"operation,omitempty"` // "INSERT", "UPDATE", "DELETE", "NOTIFY"
	Tenant    string         `json:"tenant,omitempty"`
	Record    map[string]any `json:"record,omitempty"`
	OldRecord map[string]any `json:"old_record,omitempty"`
	Raw       any            `json:"raw,omitempty"`
	Timestamp time.Time      `json:"timestamp"`
}

// Notification is a single raw channel/payload pair from Postgres LISTEN/NOTIFY or an outbox stream.
type Notification struct {
	Channel string
	Payload string
}

// NotifySource streams live database notifications until ctx is cancelled.
type NotifySource interface {
	Next(ctx context.Context) (Notification, error)
	Close(ctx context.Context) error
}

// PGListenSource connects to PostgreSQL via pgx and executes LISTEN on allowlisted channels.
type PGListenSource struct {
	conn *pgx.Conn
}

// DialPGListen opens a dedicated pgx connection and runs LISTEN on each safe channel name.
func DialPGListen(ctx context.Context, dsn string, channels []string) (*PGListenSource, error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("connect postgres LISTEN: %w", err)
	}
	for _, ch := range channels {
		ch = strings.TrimSpace(ch)
		if ch == "" || !isSafePGIdent(ch) {
			continue
		}
		if _, err := conn.Exec(ctx, "LISTEN "+pgx.Identifier{ch}.Sanitize()); err != nil {
			_ = conn.Close(ctx)
			return nil, fmt.Errorf("LISTEN %q: %w", ch, err)
		}
	}
	return &PGListenSource{conn: conn}, nil
}

func (p *PGListenSource) Next(ctx context.Context) (Notification, error) {
	n, err := p.conn.WaitForNotification(ctx)
	if err != nil {
		return Notification{}, err
	}
	return Notification{Channel: n.Channel, Payload: n.Payload}, nil
}

func (p *PGListenSource) Close(ctx context.Context) error {
	if p.conn == nil {
		return nil
	}
	return p.conn.Close(ctx)
}

// CDCBridge fans out live Postgres LISTEN/NOTIFY or WAL CDC events to tenant-scoped SSE subscribers,
// optional HTTP CDC webhooks, and optional Google Cloud Pub/Sub REST topics.
type CDCBridge struct {
	cfg        config.RealtimeConfig
	broker     *Broker
	httpClient *http.Client

	mu     sync.Mutex
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewCDCBridge constructs a CDCBridge wired to broker.
func NewCDCBridge(cfg config.RealtimeConfig, broker *Broker, httpClient *http.Client) *CDCBridge {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &CDCBridge{
		cfg:        cfg,
		broker:     broker,
		httpClient: httpClient,
	}
}

// Start runs the background LISTEN/CDC consumption loop against src until Stop is called.
func (c *CDCBridge) Start(src NotifySource) {
	ctx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	c.cancel = cancel
	c.mu.Unlock()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer func() { _ = src.Close(context.Background()) }()
		for {
			n, err := src.Next(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			c.DispatchNotification(ctx, n)
		}
	}()
}

// Stop cancels the LISTEN loop and waits for graceful shutdown.
func (c *CDCBridge) Stop() {
	c.mu.Lock()
	cancel := c.cancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	c.wg.Wait()
}

// DispatchNotification parses a raw notification into a normalized CDCEvent and fans out to SSE + sinks.
func (c *CDCBridge) DispatchNotification(ctx context.Context, n Notification) (CDCEvent, int) {
	ev := ParseCDCPayload(n.Channel, n.Payload)
	_, delivered := c.broker.Publish(ev.Channel, ev.Tenant, ev)

	if strings.TrimSpace(c.cfg.CDCWebhookURL) != "" {
		c.postWebhook(ctx, c.cfg.CDCWebhookURL, ev)
	}
	if strings.TrimSpace(c.cfg.PubSubEndpoint) != "" {
		c.publishPubSub(ctx, c.cfg.PubSubEndpoint, ev)
	}
	if strings.TrimSpace(c.cfg.EventarcEndpoint) != "" {
		ce := gcp.NewCloudEvent("//cloudsql-edge/cdc", "com.cloudsql.edge.cdc.row_changed", ev.Table, ev.Tenant, map[string]any{
			"channel":   ev.Channel,
			"table":     ev.Table,
			"operation": ev.Operation,
			"record":    ev.Record,
		})
		_ = gcp.EmitCloudEvent(ctx, c.httpClient, c.cfg.EventarcEndpoint, ce)
	}
	return ev, delivered
}

// ParseCDCPayload normalizes structured JSON CDC notifications (`{tenant, table, op, record}`) or raw strings.
func ParseCDCPayload(channel, payload string) CDCEvent {
	ev := CDCEvent{
		Channel:   channel,
		Operation: "NOTIFY",
		Timestamp: time.Now().UTC(),
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(payload), &m); err != nil {
		ev.Raw = payload
		return ev
	}
	if t, ok := m["tenant"].(string); ok {
		ev.Tenant = t
	} else if t, ok := m["tenant_id"].(string); ok {
		ev.Tenant = t
	}
	if tbl, ok := m["table"].(string); ok {
		ev.Table = tbl
	}
	if op, ok := m["op"].(string); ok && op != "" {
		ev.Operation = strings.ToUpper(op)
	} else if op, ok := m["operation"].(string); ok && op != "" {
		ev.Operation = strings.ToUpper(op)
	}
	if rec, ok := m["record"].(map[string]any); ok {
		ev.Record = rec
		if ev.Tenant == "" {
			if t, ok := rec["tenant_id"].(string); ok {
				ev.Tenant = t
			}
		}
	} else if rec, ok := m["new"].(map[string]any); ok {
		ev.Record = rec
	}
	if oldRec, ok := m["old_record"].(map[string]any); ok {
		ev.OldRecord = oldRec
	} else if oldRec, ok := m["old"].(map[string]any); ok {
		ev.OldRecord = oldRec
	}
	if ev.Record == nil {
		ev.Raw = m
	}
	return ev
}

func (c *CDCBridge) postWebhook(ctx context.Context, url string, ev CDCEvent) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if resp, err := c.httpClient.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

func (c *CDCBridge) publishPubSub(ctx context.Context, endpoint string, ev CDCEvent) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	// Standard Google Cloud Pub/Sub REST v1 publish envelope.
	envelope := map[string]any{
		"messages": []map[string]any{
			{
				"data": base64.StdEncoding.EncodeToString(raw),
				"attributes": map[string]string{
					"channel":   ev.Channel,
					"table":     ev.Table,
					"operation": ev.Operation,
					"tenant":    ev.Tenant,
				},
			},
		},
	}
	b, _ := json.Marshal(envelope)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if resp, err := c.httpClient.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

func isSafePGIdent(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		if !ok {
			return false
		}
	}
	return true
}
