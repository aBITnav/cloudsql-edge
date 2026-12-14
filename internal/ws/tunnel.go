package ws

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"golang.org/x/net/websocket"
)

const Subprotocol = "cloudsql-edge.v1"

// Tunnel bridges authenticated WebSocket binary frames directly to a raw Cloud SQL connection
// dialed via cloud-sql-go-connector (or direct TCP DSN), enabling Neon-style wire drivers over HTTPS/443.
type Tunnel struct {
	cfg    config.WSConfig
	engine db.Engine
	logger *slog.Logger
	active atomic.Int64
}

// NewTunnel creates a WebSocket wire tunnel handler.
func NewTunnel(cfg config.WSConfig, engine db.Engine, logger *slog.Logger) *Tunnel {
	if cfg.MaxActive <= 0 {
		cfg.MaxActive = 128
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	return &Tunnel{
		cfg:    cfg,
		engine: engine,
		logger: logger,
	}
}

// ActiveCount returns the number of active WebSocket wire tunnels.
func (t *Tunnel) ActiveCount() int64 {
	return t.active.Load()
}

// ServeHTTP upgrades an already-authenticated HTTP request and pipes binary wire frames to Cloud SQL.
func (t *Tunnel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !t.cfg.Enabled {
		http.Error(w, `{"error":{"code":"WS_DISABLED","message":"WebSocket wire tunnel is disabled"}}`, http.StatusNotFound)
		return
	}
	if int(t.active.Load()) >= t.cfg.MaxActive {
		http.Error(w, `{"error":{"code":"WS_CAPACITY","message":"WebSocket tunnel capacity reached","retryable":true}}`, http.StatusServiceUnavailable)
		return
	}

	wsServer := websocket.Server{
		Handshake: func(wsCfg *websocket.Config, req *http.Request) error {
			// Negotiate cloudsql-edge.v1 subprotocol cleanly if client offered it (e.g. alongside bearer.<token>).
			for _, p := range wsCfg.Protocol {
				if strings.TrimSpace(p) == Subprotocol {
					wsCfg.Protocol = []string{Subprotocol}
					return nil
				}
			}
			wsCfg.Protocol = nil
			return nil
		},
		Handler: func(wsConn *websocket.Conn) {
			wsConn.PayloadType = websocket.BinaryFrame
			t.bridge(r.Context(), wsConn)
		},
	}
	wsServer.ServeHTTP(w, r)
}

func (t *Tunnel) bridge(ctx context.Context, wsConn *websocket.Conn) {
	t.active.Add(1)
	defer t.active.Add(-1)
	defer wsConn.Close()

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	rawConn, err := t.engine.DialRaw(dialCtx)
	cancel()
	if err != nil {
		t.logger.Error("ws tunnel dial failed", "error", err)
		return
	}
	defer rawConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	// WebSocket -> Cloud SQL
	go func() {
		defer wg.Done()
		defer rawConn.Close()
		buf := make([]byte, 32*1024)
		for {
			_ = wsConn.SetReadDeadline(time.Now().Add(t.cfg.IdleTimeout))
			n, err := wsConn.Read(buf)
			if n > 0 {
				_ = rawConn.SetWriteDeadline(time.Now().Add(t.cfg.IdleTimeout))
				if _, werr := rawConn.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					t.logger.Debug("ws->db read ended", "error", err)
				}
				return
			}
		}
	}()

	// Cloud SQL -> WebSocket
	go func() {
		defer wg.Done()
		defer wsConn.Close()
		buf := make([]byte, 32*1024)
		for {
			_ = rawConn.SetReadDeadline(time.Now().Add(t.cfg.IdleTimeout))
			n, err := rawConn.Read(buf)
			if n > 0 {
				_ = wsConn.SetWriteDeadline(time.Now().Add(t.cfg.IdleTimeout))
				if _, werr := wsConn.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					t.logger.Debug("db->ws read ended", "error", err)
				}
				return
			}
		}
	}()

	wg.Wait()
}
