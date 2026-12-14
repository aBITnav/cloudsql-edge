package realtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

type cdcRTFunc func(*http.Request) (*http.Response, error)

func (f cdcRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type chanNotifySource struct {
	ch chan Notification
}

func (c *chanNotifySource) Next(ctx context.Context) (Notification, error) {
	select {
	case <-ctx.Done():
		return Notification{}, ctx.Err()
	case n := <-c.ch:
		return n, nil
	}
}

func (c *chanNotifySource) Close(context.Context) error { return nil }

func TestCDCBridgeFansOutToTenantSSEWebhookAndPubSub(t *testing.T) {
	broker := NewBroker(config.RealtimeConfig{
		Enabled:         true,
		AllowedChannels: []string{"orders_changed"},
		MaxSubscribers:  16,
	})
	chAcme, unsubAcme, err := broker.Subscribe("orders_changed", "acme")
	if err != nil {
		t.Fatal(err)
	}
	defer unsubAcme()
	chGlobex, unsubGlobex, err := broker.Subscribe("orders_changed", "globex")
	if err != nil {
		t.Fatal(err)
	}
	defer unsubGlobex()

	webhookCh := make(chan string, 1)
	pubsubCh := make(chan string, 1)

	client := &http.Client{
		Transport: cdcRTFunc(func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(r.URL.String(), "webhook") {
				webhookCh <- string(b)
			} else {
				pubsubCh <- string(b)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	bridge := NewCDCBridge(config.RealtimeConfig{
		Enabled:       true,
		CDCWebhookURL: "https://hooks.example.invalid/webhook",
		PubSubEndpoint: "https://pubsub.googleapis.com/v1/projects/p/topics/t:publish",
	}, broker, client)

	src := &chanNotifySource{ch: make(chan Notification, 2)}
	bridge.Start(src)
	defer bridge.Stop()

	src.ch <- Notification{
		Channel: "orders_changed",
		Payload: `{"op":"insert","table":"orders","record":{"id":901,"tenant_id":"acme","total_cents":4200}}`,
	}

	// 1. Acme SSE subscriber receives event
	select {
	case msg := <-chAcme:
		ev, ok := msg.Payload.(CDCEvent)
		if !ok || ev.Operation != "INSERT" || ev.Table != "orders" || ev.Tenant != "acme" {
			t.Fatalf("unexpected CDC SSE payload: %+v", msg.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Acme CDC SSE message")
	}

	// 2. Globex SSE subscriber receives NOTHING (strict tenant isolation)
	select {
	case leaked := <-chGlobex:
		t.Fatalf("tenant isolation violated: Globex received %+v", leaked)
	default:
	}

	// 3. Webhook + Pub/Sub REST envelopes delivered
	select {
	case wh := <-webhookCh:
		if !strings.Contains(wh, `"operation":"INSERT"`) || !strings.Contains(wh, `"tenant":"acme"`) {
			t.Fatalf("unexpected CDC webhook body: %s", wh)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for CDC webhook")
	}

	select {
	case ps := <-pubsubCh:
		var env struct {
			Messages []struct {
				Data       string            `json:"data"`
				Attributes map[string]string `json:"attributes"`
			} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(ps), &env); err != nil || len(env.Messages) != 1 {
			t.Fatalf("unexpected Pub/Sub envelope: %s", ps)
		}
		decoded, _ := base64.StdEncoding.DecodeString(env.Messages[0].Data)
		if !strings.Contains(string(decoded), `"total_cents":4200`) || env.Messages[0].Attributes["tenant"] != "acme" {
			t.Fatalf("unexpected decoded Pub/Sub message: %s attrs=%+v", string(decoded), env.Messages[0].Attributes)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Pub/Sub publish")
	}
}
