package sink

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
)

func sampleEvent() Event {
	return Event{
		EventType:   "exposure.request.completed",
		Phase:       "committed",
		Outcome:     "committed",
		OrgID:       "org-1",
		WorkspaceID: "ws-1",
		Actor:       "user-subject-123",
		Action:      "item.write",
		OperationID: "attempt-abc-123",
		Causation:   &Causation{Source: "http", AttemptID: "attempt-abc-123", CausationEventID: "ev-001"},
		SourceRef:   &SourceRef{Provider: "provider-1", ResourceType: "item", ResourceID: "item-42"},
		Summary: Summary{
			Protocol:     "http",
			Method:       http.MethodPost,
			PathTemplate: "/workspaces/{workspaceId}/items/{id}",
			CapabilityID: "item.write",
			StatusCode:   http.StatusCreated,
			LatencyMS:    4,
		},
	}
}

func BenchmarkSinkEmitDisabled(b *testing.B) {
	var s *Sink
	ev := sampleEvent()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.Emit(ev)
	}
}

func BenchmarkSinkEmitEnabled(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	s := New(config.SinkConfig{
		URL:           srv.URL + "/events",
		Kind:          "audit",
		Methods:       []string{"POST"},
		IncludeDenies: true,
		BufferSize:    16384,
		BatchSize:     256,
		FlushInterval: 10 * time.Millisecond,
		Timeout:       2 * time.Second,
	}, nil)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Close(ctx)
	}()

	ev := sampleEvent()
	b.Run("sequential", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			s.Emit(ev)
		}
	})
	b.Run("parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				s.Emit(ev)
			}
		})
	})
}

func BenchmarkSinkEmitSaturatedDrop(b *testing.B) {
	// Construct a sink with a full unconsumed channel to measure pure drop-path latency.
	s := &Sink{
		cfg: config.SinkConfig{Kind: "audit"},
		ch:  make(chan Event, 1),
	}
	s.ch <- sampleEvent()
	ev := sampleEvent()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Emit(ev)
	}
}

func BenchmarkSinkFinalize(b *testing.B) {
	s := &Sink{cfg: config.SinkConfig{Kind: "audit"}}
	base := sampleEvent()
	base.CreatedAt = "2026-12-25T07:00:00.000000000Z"

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ev := base
		if !s.finalize(&ev) {
			b.Fatal("finalize failed")
		}
	}
}

func BenchmarkSinkSendBatch(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	for _, batchSize := range []int{1, 16, 64} {
		b.Run(fmt.Sprintf("batch_%d", batchSize), func(b *testing.B) {
			s := &Sink{
				cfg: config.SinkConfig{
					URL:     srv.URL + "/events",
					Token:   "bench-token",
					Kind:    "audit",
					Timeout: 2 * time.Second,
				},
				client: defaultHTTPClient(2 * time.Second),
			}
			defer s.client.CloseIdleConnections()

			events := make([]Event, batchSize)
			for i := range events {
				ev := sampleEvent()
				s.finalize(&ev)
				events[i] = ev
			}
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s.sendBatch(ctx, events)
			}
		})
	}
}

func BenchmarkShouldEmitHTTP(b *testing.B) {
	s := &Sink{
		methods:       map[string]bool{"POST": true, "PUT": true, "PATCH": true, "DELETE": true},
		includeDenies: true,
	}
	b.Run("post_allow", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = s.ShouldEmitHTTP(http.MethodPost, false)
		}
	})
	b.Run("get_deny", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = s.ShouldEmitHTTP(http.MethodGet, true)
		}
	})
}

func BenchmarkSanitizeToken(b *testing.B) {
	b.Run("valid", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if SanitizeToken("attempt-id_12345.abcdef") == "" {
				b.Fatal("expected valid token")
			}
		}
	})
	b.Run("rejected_control", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if SanitizeToken("bad\ntoken") != "" {
				b.Fatal("expected rejected token")
			}
		}
	})
}
