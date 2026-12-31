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
	"mime"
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
	ResourceMime string `json:"resource_mime,omitempty"`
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
	createdUnix int64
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
	ownsClient    bool
	methods       map[string]bool
	allMethods    bool
	includeDenies bool

	mu         sync.RWMutex
	closed     bool
	baseCtx    context.Context
	baseCancel context.CancelFunc
	ch         chan Event
	done       chan struct{}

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
	if cfg.BatchSize > cfg.BufferSize {
		cfg.BatchSize = cfg.BufferSize
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	ownsClient := false
	if client == nil {
		client = defaultHTTPClient(cfg.Timeout)
		ownsClient = true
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
	baseCtx, baseCancel := context.WithCancel(context.Background())
	s := &Sink{
		cfg:           cfg,
		client:        client,
		ownsClient:    ownsClient,
		methods:       methods,
		allMethods:    allMethods,
		includeDenies: cfg.IncludeDenies,
		baseCtx:       baseCtx,
		baseCancel:    baseCancel,
		ch:            make(chan Event, cfg.BufferSize),
		done:          make(chan struct{}),
	}
	go s.loop()
	return s
}

func defaultHTTPClient(timeout time.Duration) *http.Client {
	tlsTimeout := 5 * time.Second
	if timeout < tlsTimeout {
		tlsTimeout = timeout
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   3 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   tlsTimeout,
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
// When IncludeDenies is true, authorization denials are emitted regardless of
// method; otherwise configured methods are still emitted.
func (s *Sink) ShouldEmitHTTP(method string, isDeny bool) bool {
	if s == nil {
		return false
	}
	if isDeny && s.includeDenies {
		return true
	}
	if s.allMethods || s.methods[method] {
		return true
	}
	for i := 0; i < len(method); i++ {
		if method[i] >= 'a' && method[i] <= 'z' {
			return s.methods[strings.ToUpper(method)]
		}
	}
	return false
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
// is already closed, the event is dropped and counted without doing digest work.
func (s *Sink) Emit(ev Event) {
	if s == nil {
		return
	}
	if ev.CreatedAt == "" {
		ev.createdUnix = time.Now().UnixNano()
	}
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
// drained or ctx expires. If ctx expires while an HTTP delivery is in flight,
// the in-flight request is cancelled immediately. Safe to call multiple times
// or on a nil *Sink.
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
		close(s.ch)
	}
	s.mu.Unlock()

	select {
	case <-s.done:
		return nil
	default:
	}

	stopCancel := context.AfterFunc(ctx, s.baseCancel)
	defer stopCancel()

	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		s.baseCancel()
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
// correlation/context tokens (rejecting control characters, whitespace, and oversized input).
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

// SanitizeMediaType parses and returns a canonical MIME media type (type/subtype,
// without parameters) bounded to 128 ASCII bytes, or "" if invalid.
func SanitizeMediaType(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 256 {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(v)
	if err != nil || mediaType == "" || len(mediaType) > 128 {
		return ""
	}
	for i := 0; i < len(mediaType); i++ {
		if mediaType[i] <= 0x20 || mediaType[i] >= 0x7f {
			return ""
		}
	}
	return mediaType
}

func sanitizeActor(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 256 {
		return ""
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] >= 0x7f {
			return ""
		}
	}
	return v
}

var eventBufPool = sync.Pool{
	New: func() any { return bytes.NewBuffer(make([]byte, 0, 512)) },
}

func formatFixedRFC3339Nano(unixNano int64) string {
	t := time.Unix(0, unixNano).UTC()
	var buf [30]byte
	return string(t.AppendFormat(buf[:0], FixedRFC3339Nano))
}

func (s *Sink) finalize(ev *Event) bool {
	if ev.Kind == "" {
		ev.Kind = s.cfg.Kind
	}
	if ev.CreatedAt == "" {
		if ev.createdUnix != 0 {
			ev.CreatedAt = formatFixedRFC3339Nano(ev.createdUnix)
		} else {
			ev.CreatedAt = formatFixedRFC3339Nano(time.Now().UnixNano())
		}
	}
	ev.OrgID = SanitizeToken(ev.OrgID)
	ev.WorkspaceID = SanitizeToken(ev.WorkspaceID)
	ev.Actor = sanitizeActor(ev.Actor)
	ev.OperationID = SanitizeToken(ev.OperationID)
	if ev.Causation != nil {
		c := *ev.Causation
		c.AttemptID = SanitizeToken(c.AttemptID)
		c.CausationEventID = SanitizeToken(c.CausationEventID)
		ev.Causation = &c
	}
	if ev.Summary.LatencyMS < 0 {
		ev.Summary.LatencyMS = 0
	}
	ev.EventID = ""
	ev.Digest = ""

	buf := eventBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 16<<10 {
			eventBufPool.Put(buf)
		}
	}()

	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(*ev); err != nil {
		return false
	}
	canonical := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))

	digestSum := sha256.Sum256(canonical)
	var digestBuf [71]byte
	copy(digestBuf[:7], "sha256:")
	hex.Encode(digestBuf[7:], digestSum[:])
	ev.Digest = string(digestBuf[:])

	// Every PEP event gets a unique server-generated 64-char hex event_id so
	// unauthenticated callers cannot suppress or collide records by replaying
	// correlation headers such as X-Attempt-ID.
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	h := sha256.New()
	h.Write([]byte("exposure.event.v1\x00"))
	h.Write(canonical)
	h.Write(nonce[:])
	var idSum [sha256.Size]byte
	var idHex [64]byte
	hex.Encode(idHex[:], h.Sum(idSum[:0]))
	ev.EventID = string(idHex[:])
	return true
}

func (s *Sink) loop() {
	defer func() {
		s.baseCancel()
		if s.ownsClient {
			s.client.CloseIdleConnections()
		}
		close(s.done)
	}()
	ticker := time.NewTicker(s.cfg.FlushInterval)
	defer ticker.Stop()

	batch := make([]Event, 0, s.cfg.BatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		s.sendBatch(s.baseCtx, batch)
		clear(batch)
		batch = batch[:0]
	}

	for {
		select {
		case ev, ok := <-s.ch:
			if !ok {
				flush()
				return
			}
			if !s.finalize(&ev) {
				s.failed.Add(1)
				continue
			}
			batch = append(batch, ev)
			if len(batch) >= s.cfg.BatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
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
