package capability

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
	"github.com/mrchypark/exposure/internal/sink"
)

func TestSinkUpstreamResponseResourceMetadataHeaders(t *testing.T) {
	var (
		mu       sync.Mutex
		received []sink.Event
	)
	sinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Events []sink.Event `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, payload.Events...)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer sinkSrv.Close()

	evSink := sink.New(config.SinkConfig{
		URL:           sinkSrv.URL,
		Kind:          "audit",
		Methods:       []string{"POST", "GET"},
		IncludeDenies: true,
		BufferSize:    16,
		BatchSize:     1,
		FlushInterval: 10 * time.Millisecond,
		Timeout:       2 * time.Second,
	}, sinkSrv.Client())

	t.Run("2xx extracts sanitized metadata and strips headers from client response", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Exposure-Resource-ID", "asset-99")
			w.Header().Set("X-Exposure-Resource-Type", "raw_asset")
			w.Header().Set("X-Exposure-Resource-Mime", "audio/mpeg; charset=utf-8")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"asset-99"}`))
		}))
		defer upstream.Close()

		p, err := New(config.ProxyConfig{
			Enabled:           true,
			AuthorizationMode: "forward-user",
			ProviderID:        "raw",
			Origin:            upstream.URL,
			MaxRequestBytes:   1 << 20,
			MaxResponseBytes:  1 << 20,
		}, "", upstream.Client(), 4)
		if err != nil {
			t.Fatal(err)
		}
		p.SetSink(evSink)

		cap := capability{
			CapabilityID: "raw.upload",
			Method:       http.MethodPost,
			PathTemplate: "/assets",
			AccessMode:   "authorized",
			Resource:     &resource{Type: "collection"},
			Response: responsePolicy{
				MaxBytes:       1024,
				Redirects:      "deny",
				ForwardHeaders: []string{"Content-Type", "X-Exposure-Resource-ID", "X-Exposure-Resource-Type", "X-Exposure-Resource-Mime"},
			},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/assets", nil)
		status, code, authzDenied, meta := p.forward(w, r, cap, "", http.Header{}, nil)
		if status != http.StatusCreated || code != "" || authzDenied {
			t.Fatalf("unexpected forward result: status=%d code=%q denied=%v", status, code, authzDenied)
		}
		// Must never leak internal X-Exposure-Resource-* headers to client even if listed in ForwardHeaders.
		for _, h := range []string{"X-Exposure-Resource-ID", "X-Exposure-Resource-Type", "X-Exposure-Resource-Mime"} {
			if got := w.Header().Get(h); got != "" {
				t.Fatalf("expected %s to be stripped from client response, got %q", h, got)
			}
		}
		p.emitHTTPEvent(evSink, r, &cap, nil, "collection", "org-1", "user-1", status, code, authzDenied, time.Now(), meta)
	})

	t.Run("non-2xx ignores metadata headers and invalid values are dropped", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Exposure-Resource-ID", "should-ignore")
			w.Header().Set("X-Exposure-Resource-Type", "should-ignore")
			w.Header().Set("X-Exposure-Resource-Mime", "audio/mpeg")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad"}`))
		}))
		defer upstream.Close()

		p, err := New(config.ProxyConfig{
			Enabled:           true,
			AuthorizationMode: "forward-user",
			ProviderID:        "raw",
			Origin:            upstream.URL,
			MaxRequestBytes:   1 << 20,
			MaxResponseBytes:  1 << 20,
		}, "", upstream.Client(), 4)
		if err != nil {
			t.Fatal(err)
		}
		cap := capability{
			CapabilityID: "raw.upload",
			Method:       http.MethodPost,
			PathTemplate: "/assets",
			AccessMode:   "authorized",
			Resource:     &resource{Type: "collection"},
			Response:     responsePolicy{MaxBytes: 1024, Redirects: "deny", ErrorStatuses: []int{400}},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/assets", nil)
		status, code, authzDenied, meta := p.forward(w, r, cap, "", http.Header{}, nil)
		if status != http.StatusBadRequest || meta != (responseMeta{}) {
			t.Fatalf("expected empty meta on 400, got status=%d meta=%+v", status, meta)
		}
		p.emitHTTPEvent(evSink, r, &cap, nil, "collection", "org-1", "user-1", status, code, authzDenied, time.Now(), meta)

		// Invalid/duplicate headers are safely ignored by extractResponseMeta.
		badH := http.Header{}
		badH.Add("X-Exposure-Resource-ID", "a")
		badH.Add("X-Exposure-Resource-ID", "b")
		badH.Set("X-Exposure-Resource-Type", "bad value with space")
		badH.Set("X-Exposure-Resource-Mime", "not a valid/mime/type")
		if got := extractResponseMeta(badH); got != (responseMeta{}) {
			t.Fatalf("expected invalid/duplicate headers to be dropped, got %+v", got)
		}
	})

	if err := evSink.Close(context.Background()); err != nil {
		t.Fatalf("sink Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 sink events, got %d", len(received))
	}
	ev0 := received[0]
	if ev0.SourceRef == nil || ev0.SourceRef.ResourceID != "asset-99" || ev0.SourceRef.ResourceType != "raw_asset" {
		t.Fatalf("unexpected source_ref on 2xx event: %+v", ev0.SourceRef)
	}
	if ev0.Summary.ResourceMime != "audio/mpeg" {
		t.Fatalf("expected summary.resource_mime=audio/mpeg, got %q", ev0.Summary.ResourceMime)
	}
	ev1 := received[1]
	if ev1.SourceRef == nil || ev1.SourceRef.ResourceID != "collection" || ev1.SourceRef.ResourceType != "collection" || ev1.Summary.ResourceMime != "" {
		t.Fatalf("expected 400 event to retain request source_ref without response meta: ref=%+v mime=%q", ev1.SourceRef, ev1.Summary.ResourceMime)
	}
}
