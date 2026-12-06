package capability

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
)

func mutationProxyFixture(t *testing.T, handler http.HandlerFunc) (*Proxy, capability) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	c, fields, binding := pepMutationFixture(http.MethodPatch)
	c.Request.FieldConstraints, c.Request.ScopeBinding = fields, binding
	c.Response = responsePolicy{MaxBytes: 1024, ErrorStatuses: []int{404}, ForwardHeaders: []string{"content-type", "x-native-error"}}
	p := &Proxy{origin: origin, http: server.Client(), cfg: config.ProxyConfig{AuthorizationMode: "service-token", UpstreamToken: "synthetic-server-token", MaxResponseBytes: 1024}}
	return p, c
}

func TestPEPMutationProxyOrdinaryMetadataProof(t *testing.T) {
	var calls atomic.Int32
	p, c := mutationProxyFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/metadata/zzzz" || r.URL.RawQuery != "fields=id%2Cparent" || r.Header.Get("Authorization") != "synthetic-server-token" {
			t.Errorf("metadata request %s %s headers=%v", r.Method, r.URL, r.Header)
		}
		for _, header := range []string{"X-Authz-Scope", "X-Grant-Gateway-Key", "X-Grant-Subject", "X-Grant-App-Auth-Key"} {
			if r.Header.Get(header) != "" {
				t.Errorf("unexpected metadata header %s", header)
			}
		}
		_, _ = io.WriteString(w, `{"id":"zzzz","parent":"aaaa"}`)
	})
	until := time.Now().Add(time.Minute)
	p.cfg.AuthorizationContext = true // Never attach backend context even if another mode uses it.
	proof, err := prepareScopeMutation(context.Background(), c, c.Request.FieldConstraints, c.Request.ScopeBinding, []byte(`{"name":"renamed"}`), map[string]string{"key": "zzzz"}, pepMutationScope("aaaa"), until, p.mutationLookupFor(c), time.Now)
	if err != nil || proof.Identity != "zzzz" || proof.Parent != "aaaa" || calls.Load() != 1 {
		t.Fatalf("proof=%+v err=%v calls=%d", proof, err, calls.Load())
	}
}

func TestPEPMutationProxyNativeNotFoundAndForeignParent(t *testing.T) {
	for _, scenario := range []string{"admitted404", "unadmitted404", "foreign parent", "backend503", "canceled", "expiry after404"} {
		t.Run(scenario, func(t *testing.T) {
			var calls, writes atomic.Int32
			const nativeError = `{"code":404,"message":"record missing","data":{}}`
			p, c := mutationProxyFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					writes.Add(1)
				}
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "public, max-age=1000")
				w.Header().Set("X-Native-Error", "kept")
				w.Header().Set("X-Unlisted-Secret", "hidden")
				if scenario == "foreign parent" {
					_, _ = io.WriteString(w, `{"id":"zzzz","parent":"bbbb"}`)
					return
				}
				if scenario == "backend503" {
					w.WriteHeader(http.StatusServiceUnavailable)
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
				_, _ = io.WriteString(w, nativeError)
			})
			if scenario == "unadmitted404" {
				c.Response.ErrorStatuses = nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario == "canceled" {
				cancel()
			}
			until := time.Now().Add(time.Minute)
			now := func() time.Time {
				if scenario == "expiry after404" && calls.Load() > 0 {
					return until
				}
				return time.Now()
			}
			proof, err := prepareScopeMutation(ctx, c, c.Request.FieldConstraints, c.Request.ScopeBinding, []byte(`{}`), map[string]string{"key": "zzzz"}, pepMutationScope("aaaa"), until, p.mutationLookupFor(c), now)
			if err == nil || proof != nil || writes.Load() != 0 {
				t.Fatalf("proof=%+v err=%v writes=%d", proof, err, writes.Load())
			}
			recorder := httptest.NewRecorder()
			if handled := writeMutationLookupError(recorder, err); handled != (scenario == "admitted404") {
				t.Fatalf("handled=%v err=%v", handled, err)
			}
			if scenario == "admitted404" {
				if recorder.Code != 404 || recorder.Body.String() != nativeError || recorder.Header().Get("Cache-Control") != "no-store" || recorder.Header().Get("X-Native-Error") != "kept" || recorder.Header().Get("X-Unlisted-Secret") != "" {
					t.Fatalf("response=%+v body=%s", recorder.Result(), recorder.Body)
				}
			} else if scenario == "foreign parent" || scenario == "expiry after404" {
				var native *mutationLookupError
				if errors.As(err, &native) {
					t.Fatal("foreign parent disclosed as missing record")
				}
			} else if scenario != "canceled" {
				var dependency decisionError
				if !errors.As(err, &dependency) || dependency.status != 502 {
					t.Fatalf("expected dependency error: %v", err)
				}
				p.writeDecisionError(recorder, err)
				if recorder.Code < 400 || recorder.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("dependency response=%+v", recorder.Result())
				}
			}
			wantCalls := int32(1)
			if scenario == "canceled" {
				wantCalls = 0
			}
			if calls.Load() != wantCalls {
				t.Fatalf("calls=%d", calls.Load())
			}
		})
	}
}

func TestPEPMutationProxyBlocksRedirectAndBounds(t *testing.T) {
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
	t.Cleanup(target.Close)
	for _, scenario := range []string{"redirect", "lookup bound", "runtime bound", "capability bound", "notfound bound", "connection nomination"} {
		t.Run(scenario, func(t *testing.T) {
			p, c := mutationProxyFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if scenario == "redirect" {
					http.Redirect(w, r, target.URL, http.StatusFound)
					return
				}
				if scenario == "connection nomination" {
					w.Header().Set("Connection", "X-Untrusted")
					w.Header().Set("X-Untrusted", "value")
				}
				if scenario == "notfound bound" {
					w.WriteHeader(404)
				}
				_, _ = io.WriteString(w, strings.Repeat("x", 65))
			})
			max := uint64(64)
			if scenario == "runtime bound" {
				max = 100
				p.cfg.MaxResponseBytes = 64
			}
			if scenario == "capability bound" {
				max = 100
				c.Response.MaxBytes = 64
			}
			reader, err := p.mutationLookupFor(c)(context.Background(), "/metadata/zzzz", "", max)
			if reader != nil {
				_ = reader.Close()
			}
			if err == nil {
				t.Fatal("unsafe response admitted")
			}
			if writeMutationLookupError(httptest.NewRecorder(), err) {
				t.Fatal("invalid native404 forwarded")
			}
		})
	}
	if redirected.Load() != 0 {
		t.Fatalf("redirect followed %d times", redirected.Load())
	}
}

type mutationRoundTripper func(*http.Request) (*http.Response, error)

func (f mutationRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPEPMutationProxyClosesBodiesAndTransportErrors(t *testing.T) {
	for _, scenario := range []string{"valid", "notfound", "unexpected", "oversized", "read failure", "timeout"} {
		t.Run(scenario, func(t *testing.T) {
			p, c := mutationProxyFixture(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected real transport") })
			reader := &mutationTrackedReader{Reader: strings.NewReader(`{}`)}
			status := 200
			switch scenario {
			case "notfound":
				status = 404
			case "unexpected":
				status = 503
			case "oversized":
				reader.Reader = strings.NewReader(strings.Repeat("x", 65))
			case "read failure":
				reader.Reader = mutationErrorReader{}
			}
			redirectPolicyCalled := false
			p.http = &http.Client{Transport: mutationRoundTripper(func(r *http.Request) (*http.Response, error) {
				if scenario == "timeout" {
					return nil, context.DeadlineExceeded
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: reader, Request: r}, nil
			}), CheckRedirect: func(*http.Request, []*http.Request) error { redirectPolicyCalled = true; return nil }}
			body, err := p.mutationLookupFor(c)(context.Background(), "/metadata/zzzz", "", 64)
			if body != nil {
				_ = body.Close()
			}
			if (err == nil) != (scenario == "valid") {
				t.Fatalf("err=%v", err)
			}
			if scenario != "timeout" && !reader.closed {
				t.Fatal("upstream body not closed")
			}
			if reader.read > 65 {
				t.Fatalf("unbounded read %d", reader.read)
			}
			if redirectPolicyCalled {
				t.Fatal("mutated original redirect policy")
			}
		})
	}
}

func TestPEPMutationProxyRejectsInvalidLookupBeforeDispatch(t *testing.T) {
	for _, scenario := range []string{"absolute", "network path", "traversal", "encoded", "embedded query", "noncanonical query", "zero bound", "oversized bound", "no token", "wrong mode", "zero runtime bound", "zero response bound"} {
		t.Run(scenario, func(t *testing.T) {
			var calls atomic.Int32
			p, c := mutationProxyFixture(t, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
			relativePath, query, max := "/metadata/zzzz", "", uint64(64)
			switch scenario {
			case "absolute":
				relativePath = "http://foreign.invalid/metadata/zzzz"
			case "network path":
				relativePath = "//foreign.invalid/metadata/zzzz"
			case "traversal":
				relativePath = "/metadata/../zzzz"
			case "encoded":
				relativePath = "/metadata/%2e%2e/zzzz"
			case "embedded query":
				relativePath = "/metadata/zzzz?caller=true"
			case "noncanonical query":
				query = "fields=id,parent"
			case "zero bound":
				max = 0
			case "oversized bound":
				max = 1<<20 + 1
			case "no token":
				p.cfg.UpstreamToken = ""
			case "wrong mode":
				p.cfg.AuthorizationMode = "forward-user"
			case "zero runtime bound":
				p.cfg.MaxResponseBytes = 0
			case "zero response bound":
				c.Response.MaxBytes = 0
			}
			reader, err := p.mutationLookupFor(c)(context.Background(), relativePath, query, max)
			if reader != nil {
				_ = reader.Close()
			}
			if err == nil || calls.Load() != 0 {
				t.Fatalf("err=%v calls=%d", err, calls.Load())
			}
		})
	}
}
