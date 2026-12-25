// Package sink implements an optional, non-blocking, fail-open asynchronous
// HTTP batch event sink for Exposure PEP requests and authorization denials.
package sink

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mrchypark/exposure/internal/config"
)

// FixedRFC3339Nano formats UTC timestamps with fixed 9-digit nanosecond width.
const FixedRFC3339Nano = "2006-01-02T15:04:05.000000000Z"

// Causation records request correlation metadata propagated via safe headers.
type Causation struct {
	Source           string `json:"source"`
	AttemptID        string `json:"attempt_id,omitempty"`
	CausationEventID string `json:"causation_event_id,omitempty"`
}

// SourceRef identifies the protected provider and target resource.
type SourceRef struct {
	Provider     string `json:"provider,omitempty"`
	ResourceType string `json:"resource_type,omitempty"`
	ResourceID   string `json:"resource_id,omitempty"`
}

// Summary holds sanitized, body-free and query-free request metadata.
type Summary struct {
	Protocol     string `json:"protocol"`
	Method       string `json:"method,omitempty"`
	PathTemplate string `json:"path_template,omitempty"`
	FullMethod   string `json:"full_method,omitempty"`
	CapabilityID string `json:"capability_id,omitempty"`
	StatusCode   int    `json:"status_code,omitempty"`
	GRPCCode     string `json:"grpc_code,omitempty"`
	LatencyMS    int64  `json:"latency_ms"`
	ErrorCode    string `json:"error_code,omitempty"`
}

// Event is an EventRecord-compatible payload emitted by Exposure PEP handlers.
// It never contains raw request/response bodies, credentials, cookies, or query strings.
type Event struct {
	EventID     string     `json:"event_id"`
	Kind        string     `json:"kind"`
	EventType   string     `json:"event_type"`
	Phase       string     `json:"phase"`
	Outcome     string     `json:"outcome"`
	OrgID       string     `json:"org_id,omitempty"`
	WorkspaceID string     `json:"workspace_id,omitempty"`
	Actor       string     `json:"actor,omitempty"`
	Action      string     `json:"action,omitempty"`
	OperationID string     `json:"operation_id,omitempty"`
	Causation   *Causation `json:"causation,omitempty"`
	SourceRef   *SourceRef `json:"source_ref,omitempty"`
	Summary     Summary    `json:"summary"`
	Digest      string     `json:"digest"`
	CreatedAt   string     `json:"created_at"`
}

// Stats reports cumulative non-blocking sink counters.
type Stats struct {
	Enqueued uint64 `json:"enqueued"`
	Sent     uint64 `json:"sent"`
	Dropped  uint64 `json:"dropped"`
	Failed   uint64 `json:"failed"`
}

// Sink buffers events in a bounded channel and flushes batches asynchronously.
// All methods are safe to call on a nil *Sink (no-op).
type Sink struct {
	cfg           config.SinkConfig
	client        *http.Client
	methods       map[string]bool
	allMethods    bool
	includeDenies bool

	mu          sync.RWMutex
	closed      bool
	shutdownCtx context.Context
	ch          chan Event
	done        chan struct{}

	enqueued atomic.Uint64
	sent     atomic.Uint64
	dropped  atomic.Uint64
	failed   atomic.Uint64
}

// New constructs and starts a background Sink when cfg.Enabled() is true.
// When cfg.Enabled() is false, New returns nil without starting any goroutines.
func New(cfg config.SinkConfig, client *http.Client) *Sink {
	if !cfg.Enabled() {
		return nil
	}
	if cfg.Kind == "" {
		cfg.Kind = "audit"
	}
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = 1024
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 64
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if client == nil {
		client = defaultHTTPClient(cfg.Timeout)
	}
	methods := make(map[string]bool, len(cfg.Methods))
	allMethods := false
	for _, m := range cfg.Methods {
		if m == "*" {
			allMethods = true
			continue
		}
		methods[strings.ToUpper(m)] = true
	}
	s := &Sink{
		cfg:           cfg,
		client:        client,
		methods:       methods,
		allMethods:    allMethods,
		includeDenies: cfg.IncludeDenies,
		ch:            make(chan Event, cfg.BufferSize),
		done:          make(chan struct{}),
	}
	go s.loop()
	return s
}

func defaultHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   3 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ShouldEmitHTTP reports whether an HTTP request outcome should be emitted.
func (s *Sink) ShouldEmitHTTP(method string, isDeny bool) bool {
	if s == nil {
		return false
	}
	if isDeny {
		return s.includeDenies
	}
	return s.allMethods || s.methods[method]
}

// ShouldEmitGRPC reports whether a gRPC unary request outcome should be emitted.
func (s *Sink) ShouldEmitGRPC(isDeny bool) bool {
	if s == nil {
		return false
	}
	if isDeny {
		return s.includeDenies
	}
	return true
}

// Emit enqueues an event without blocking. If the buffer is full or the sink
// is already closed, the event is dropped and counted.
func (s *Sink) Emit(ev Event) {
	if s == nil {
		return
	}
	s.finalize(&ev)
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		s.dropped.Add(1)
		return
	}
	select {
	case s.ch <- ev:
		s.enqueued.Add(1)
	default:
		s.dropped.Add(1)
	}
	s.mu.RUnlock()
}

// Close stops accepting new events and flushes all buffered events until
// drained or ctx expires. Safe to call multiple times or on a nil *Sink.
func (s *Sink) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.shutdownCtx = ctx
		close(s.ch)
	}
	s.mu.Unlock()

	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stats returns a snapshot of sink counters.
func (s *Sink) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	return Stats{
		Enqueued: s.enqueued.Load(),
		Sent:     s.sent.Load(),
		Dropped:  s.dropped.Load(),
		Failed:   s.failed.Load(),
	}
}

// SanitizeToken returns a safe, bounded printable ASCII value for caller-supplied
// correlation/context headers (rejecting control characters, whitespace, and oversized input).
func SanitizeToken(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 128 {
		return ""
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= 0x20 || v[i] >= 0x7f {
			return ""
		}
	}
	return v
}

func (s *Sink) finalize(ev *Event) {
	if ev.Kind == "" {
		ev.Kind = s.cfg.Kind
	}
	if ev.CreatedAt == "" {
		ev.CreatedAt = time.Now().UTC().Format(FixedRFC3339Nano)
	}
	ev.OrgID = SanitizeToken(ev.OrgID)
	ev.WorkspaceID = SanitizeToken(ev.WorkspaceID)
	ev.OperationID = SanitizeToken(ev.OperationID)
	if ev.Causation != nil {
		ev.Causation.AttemptID = SanitizeToken(ev.Causation.AttemptID)
		ev.Causation.CausationEventID = SanitizeToken(ev.Causation.CausationEventID)
	}
	if ev.Summary.LatencyMS < 0 {
		ev.Summary.LatencyMS = 0
	}
	ev.EventID = ""
	ev.Digest = ""

	canonical, err := canonicalEventBytes(*ev)
	if err != nil {
		return
	}
	digestSum := sha256.Sum256(canonical)
	ev.Digest = "sha256:" + hex.EncodeToString(digestSum[:])

	// Deterministic idempotent event_id when operation_id is present;
	// unique per-event hash otherwise.
	if ev.OperationID != "" {
		idPayload, _ := canonicalEventBytes(Event{
			Kind:        ev.Kind,
			EventType:   ev.EventType,
			Phase:       ev.Phase,
			Outcome:     ev.Outcome,
			OrgID:       ev.OrgID,
			WorkspaceID: ev.WorkspaceID,
			Actor:       ev.Actor,
			Action:      ev.Action,
			OperationID: ev.OperationID,
			SourceRef:   ev.SourceRef,
			Summary: Summary{
				Protocol:     ev.Summary.Protocol,
				Method:       ev.Summary.Method,
				PathTemplate: ev.Summary.PathTemplate,
				FullMethod:   ev.Summary.FullMethod,
				CapabilityID: ev.Summary.CapabilityID,
			},
		})
		h := sha256.New()
		h.Write([]byte("exposure.event.idempotent.v1\x00"))
		h.Write(idPayload)
		ev.EventID = hex.EncodeToString(h.Sum(nil))
	} else {
		var nonce [16]byte
		_, _ = rand.Read(nonce[:])
		h := sha256.New()
		h.Write([]byte("exposure.event.v1\x00"))
		h.Write(canonical)
		h.Write(nonce[:])
		ev.EventID = hex.EncodeToString(h.Sum(nil))
	}
}

func canonicalEventBytes(ev Event) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ev); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (s *Sink) loop() {
	defer close(s.done)
	ticker := time.NewTicker(s.cfg.FlushInterval)
	defer ticker.Stop()

	batch := make([]Event, 0, s.cfg.BatchSize)
	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		s.sendBatch(ctx, batch)
		batch = batch[:0]
	}

	currentCtx := func() context.Context {
		s.mu.RLock()
		ctx := s.shutdownCtx
		s.mu.RUnlock()
		if ctx != nil {
			return ctx
		}
		return context.Background()
	}

	for {
		select {
		case ev, ok := <-s.ch:
			if !ok {
				flush(currentCtx())
				return
			}
			batch = append(batch, ev)
			if len(batch) >= s.cfg.BatchSize {
				flush(currentCtx())
			}
		case <-ticker.C:
			flush(currentCtx())
		}
	}
}

type batchPayload struct {
	Events []Event `json:"events"`
}

func (s *Sink) sendBatch(parent context.Context, events []Event) {
	if parent.Err() != nil {
		s.failed.Add(uint64(len(events)))
		return
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(batchPayload{Events: events}); err != nil {
		s.failed.Add(uint64(len(events)))
		slog.Warn("event sink encode failed", "count", len(events), "error", err)
		return
	}

	ctx, cancel := context.WithTimeout(parent, s.cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.URL, bytes.NewReader(buf.Bytes()))
	if err != nil {
		s.failed.Add(uint64(len(events)))
		slog.Warn("event sink request build failed", "count", len(events), "error", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if s.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.cfg.Token)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		s.failed.Add(uint64(len(events)))
		slog.Warn("event sink delivery failed", "count", len(events), "error", err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.failed.Add(uint64(len(events)))
		slog.Warn("event sink rejected batch", "count", len(events), "status", resp.StatusCode)
		return
	}
	s.sent.Add(uint64(len(events)))
}

// String summarizes sink status without exposing credentials.
func (s *Sink) String() string {
	if s == nil {
		return "sink(disabled)"
	}
	st := s.Stats()
	return fmt.Sprintf("sink(url=%s enqueued=%d sent=%d dropped=%d failed=%d)", s.cfg.URL, st.Enqueued, st.Sent, st.Dropped, st.Failed)
}
