package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// BatchedBigQuerySink batches secret-free audit events and streams them into Google Cloud BigQuery
// via the public BigQuery REST v2 `tabledata.insertAll` API (or a custom BigQuery-compatible collector).
type BatchedBigQuerySink struct {
	endpoint      string
	batchSize     int
	flushInterval time.Duration
	bearerToken   string
	client        *http.Client

	mu     sync.Mutex
	buf    []Event
	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewBatchedBigQuerySink constructs and starts a BatchedBigQuerySink targeting "project.dataset.table"
// or a full HTTP URL.
func NewBatchedBigQuerySink(tableOrURL string, batchSize int, flushInterval time.Duration, bearerToken string, client *http.Client) *BatchedBigQuerySink {
	if batchSize <= 0 {
		batchSize = 50
	}
	if flushInterval <= 0 {
		flushInterval = 5 * time.Second
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	ep := resolveBigQueryEndpoint(tableOrURL)
	s := &BatchedBigQuerySink{
		endpoint:      ep,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		bearerToken:   bearerToken,
		client:        client,
		buf:           make([]Event, 0, batchSize),
		stopCh:        make(chan struct{}),
	}
	s.wg.Add(1)
	go s.flushLoop()
	return s
}

// Enqueue appends an audit event and triggers an immediate flush when batchSize is reached.
func (s *BatchedBigQuerySink) Enqueue(ev Event) {
	if s == nil || s.endpoint == "" {
		return
	}
	var toFlush []Event
	s.mu.Lock()
	s.buf = append(s.buf, ev)
	if len(s.buf) >= s.batchSize {
		toFlush = s.buf
		s.buf = make([]Event, 0, s.batchSize)
	}
	s.mu.Unlock()

	if len(toFlush) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = s.sendBatch(ctx, toFlush)
		cancel()
	}
}

// Flush immediately drains all buffered events to BigQuery.
func (s *BatchedBigQuerySink) Flush(ctx context.Context) error {
	if s == nil || s.endpoint == "" {
		return nil
	}
	s.mu.Lock()
	if len(s.buf) == 0 {
		s.mu.Unlock()
		return nil
	}
	batch := s.buf
	s.buf = make([]Event, 0, s.batchSize)
	s.mu.Unlock()
	return s.sendBatch(ctx, batch)
}

// Close stops the periodic flusher and flushes remaining buffered events.
func (s *BatchedBigQuerySink) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	close(s.stopCh)
	s.wg.Wait()
	return s.Flush(ctx)
}

func (s *BatchedBigQuerySink) flushLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.flushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = s.Flush(ctx)
			cancel()
		}
	}
}

func (s *BatchedBigQuerySink) sendBatch(ctx context.Context, events []Event) error {
	rows := make([]map[string]any, 0, len(events))
	for i, ev := range events {
		insertID := ev.RequestID
		if insertID == "" {
			insertID = fmt.Sprintf("%d-%d", ev.Timestamp.UnixNano(), i)
		}
		rows = append(rows, map[string]any{
			"insertId": insertID,
			"json":     ev,
		})
	}
	body, err := json.Marshal(map[string]any{
		"kind":            "bigquery#tableDataInsertAllRequest",
		"skipInvalidRows": true,
		"rows":            rows,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.bearerToken)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("bigquery insertAll returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func resolveBigQueryEndpoint(tableOrURL string) string {
	s := strings.TrimSpace(tableOrURL)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return s
	}
	// Accept "project.dataset.table" or "project:dataset.table"
	s = strings.ReplaceAll(s, ":", ".")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return ""
	}
	return fmt.Sprintf("https://bigquery.googleapis.com/bigquery/v2/projects/%s/datasets/%s/tables/%s/insertAll",
		parts[0], parts[1], parts[2])
}
