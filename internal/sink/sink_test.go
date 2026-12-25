package sink

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
)

var hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
var digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var fixedRFC3339Re = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z$`)

func TestNilSinkIsNoOp(t *testing.T) {
	s := New(config.SinkConfig{}, nil)
	if s != nil {
		t.Fatalf("expected nil sink when disabled, got %v", s)
	}
	if s.ShouldEmitHTTP(http.MethodPost, false) || s.ShouldEmitHTTP(http.MethodGet, true) || s.ShouldEmitGRPC(false) || s.ShouldEmitGRPC(true) {
		t.Fatal("nil sink should never report emit")
	}
	s.Emit(Event{EventType: "test"})
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("nil sink close error: %v", err)
	}
	if st := s.Stats(); st != (Stats{}) {
		t.Fatalf("nil sink stats=%+v, want zero", st)
	}
}

func TestOptionalTokenAndBatchDelivery(t *testing.T) {
	for _, tc := range []struct {
		name     string
		token    string
		wantAuth string
	}{
		{name: "without token", token: "", wantAuth: ""},
		{name: "with bearer token", token: "sink-secret-token", wantAuth: "Bearer sink-secret-token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var gotAuth string
			var gotEvents []Event
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				gotAuth = r.Header.Get("Authorization")
				var payload struct {
					Events []Event `json:"events"`
				}
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					mu.Unlock()
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				gotEvents = append(gotEvents, payload.Events...)
				mu.Unlock()
				w.WriteHeader(http.StatusAccepted)
			}))
			defer srv.Close()

			s := New(config.SinkConfig{
				URL:           srv.URL + "/api/v1/internal/events",
				Token:         tc.token,
				Kind:          "audit",
				Methods:       []string{"POST"},
				IncludeDenies: true,
				BufferSize:    16,
				BatchSize:     4,
				FlushInterval: time.Minute, // rely on shutdown flush
				Timeout:       2 * time.Second,
			}, nil)

			s.Emit(Event{
				EventType:   "exposure.request.completed",
				Phase:       "committed",
				Outcome:     "committed",
				OrgID:       "org-1",
				Actor:       "user-1",
				Action:      "item.write",
				OperationID: "attempt-123",
				SourceRef:   &SourceRef{Provider: "p1", ResourceType: "item", ResourceID: "i1"},
				Summary:     Summary{Protocol: "http", Method: "POST", PathTemplate: "/items/{id}", StatusCode: 200, LatencyMS: 12},
			})

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := s.Close(ctx); err != nil {
				t.Fatalf("Close: %v", err)
			}

			mu.Lock()
			defer mu.Unlock()
			if gotAuth != tc.wantAuth {
				t.Fatalf("Authorization=%q, want %q", gotAuth, tc.wantAuth)
			}
			if len(gotEvents) != 1 {
				t.Fatalf("got %d events, want 1", len(gotEvents))
			}
			ev := gotEvents[0]
			if !hex64Re.MatchString(ev.EventID) {
				t.Fatalf("invalid event_id: %q", ev.EventID)
			}
			if !digestRe.MatchString(ev.Digest) {
				t.Fatalf("invalid digest: %q", ev.Digest)
			}
			if !fixedRFC3339Re.MatchString(ev.CreatedAt) {
				t.Fatalf("invalid created_at: %q", ev.CreatedAt)
			}
			st := s.Stats()
			if st.Enqueued != 1 || st.Sent != 1 || st.Dropped != 0 || st.Failed != 0 {
				t.Fatalf("unexpected stats: %+v", st)
			}
		})
	}
}

func TestShutdownFlushesAllBufferedEvents(t *testing.T) {
	var received atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Events []Event `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received.Add(int64(len(payload.Events)))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s := New(config.SinkConfig{
		URL:           srv.URL,
		BufferSize:    128,
		BatchSize:     10,
		FlushInterval: time.Minute,
		Timeout:       2 * time.Second,
	}, nil)

	const total = 37
	for i := 0; i < total; i++ {
		s.Emit(Event{EventType: "exposure.request.completed", Phase: "committed", Outcome: "committed"})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := received.Load(); got != total {
		t.Fatalf("flushed %d events on shutdown, want %d", got, total)
	}
	if st := s.Stats(); st.Sent != total || st.Dropped != 0 || st.Failed != 0 {
		t.Fatalf("stats=%+v, want sent=%d", st, total)
	}
}

func TestFailOpenOnSlowSink5xxAndBufferSaturation(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	defer close(block)

	s := New(config.SinkConfig{
		URL:           srv.URL,
		BufferSize:    2,
		BatchSize:     1,
		FlushInterval: 10 * time.Millisecond,
		Timeout:       120 * time.Millisecond,
	}, nil)

	start := time.Now()
	for i := 0; i < 50; i++ {
		s.Emit(Event{EventType: "exposure.request.completed", Phase: "committed", Outcome: "committed"})
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Emit blocked for %v; must be non-blocking", elapsed)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.Close(ctx)

	st := s.Stats()
	if st.Dropped == 0 {
		t.Fatalf("expected buffer drops under saturation, stats=%+v", st)
	}
	if st.Failed == 0 {
		t.Fatalf("expected delivery failures on slow/500 sink, stats=%+v", st)
	}
}

func TestIdempotentEventIDWithOperationID(t *testing.T) {
	s := &Sink{cfg: config.SinkConfig{Kind: "audit"}}
	e1 := Event{
		EventType:   "exposure.request.completed",
		Phase:       "committed",
		Outcome:     "committed",
		OrgID:       "org-1",
		Actor:       "user-1",
		Action:      "item.write",
		OperationID: "attempt-42",
		CreatedAt:   "2026-12-25T07:00:00.000000001Z",
		Summary:     Summary{Protocol: "http", Method: "POST", PathTemplate: "/items/{id}", StatusCode: 200},
	}
	e2 := e1
	e2.CreatedAt = "2026-12-25T07:00:01.000000002Z"
	s.finalize(&e1)
	s.finalize(&e2)
	if e1.EventID != e2.EventID {
		t.Fatalf("expected deterministic idempotent event_id for same operation_id: %s != %s", e1.EventID, e2.EventID)
	}
	if !hex64Re.MatchString(e1.EventID) {
		t.Fatalf("unexpected event_id format: %q", e1.EventID)
	}

	e3 := e1
	e3.OperationID = ""
	e4 := e3
	s.finalize(&e3)
	s.finalize(&e4)
	if e3.EventID == e4.EventID {
		t.Fatal("expected distinct event_id when operation_id is omitted")
	}
}

func TestSanitizeToken(t *testing.T) {
	if got := SanitizeToken("ok-id_123.abc"); got != "ok-id_123.abc" {
		t.Fatalf("got %q", got)
	}
	for _, bad := range []string{"", "has space", "bad\ninject", "bad\ttab", string(make([]byte, 129))} {
		if got := SanitizeToken(bad); got != "" {
			t.Fatalf("SanitizeToken(%q) = %q, want empty", bad, got)
		}
	}
}
