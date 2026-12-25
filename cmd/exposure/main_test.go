package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/capability"
	"github.com/mrchypark/exposure/internal/config"
)

func TestStreamHealthIsListenerLivenessOnly(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stream *capability.StreamServer
		want   int
	}{
		{"disabled", nil, http.StatusNotFound},
		{"not listening", &capability.StreamServer{}, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			proxyAdmin(nil, nil, tc.stream, nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/stream-healthz", nil))
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d", w.Code, tc.want)
			}
		})
	}
}

func TestRuntimeClientsDisableEnvironmentProxyAndKeepDefaultTLSVerification(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	c := proxyHTTPClient(config.Config{DependencyTimeout: time.Second})
	defer c.CloseIdleConnections()
	transport, ok := c.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || transport.TLSClientConfig != nil {
		t.Fatalf("capability transport=%#v", c.Transport)
	}
}

func TestGrantClientsRejectUntrustedTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("untrusted TLS reached handler")
	}))
	defer server.Close()
	client := proxyHTTPClient(config.Config{DependencyTimeout: time.Second})
	defer client.CloseIdleConnections()
	if response, err := client.Get(server.URL); err == nil {
		response.Body.Close()
		t.Fatal("untrusted Grant certificate accepted")
	}
}

func TestRuntimeClientsDoNotFollowRedirects(t *testing.T) {
	var targetCalls atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		targetCalls.Add(1)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer source.Close()

	c := proxyHTTPClient(config.Config{DependencyTimeout: time.Second})
	defer c.CloseIdleConnections()
	response, err := c.Get(source.URL)
	if err != nil {
		t.Fatal("capability", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusFound {
		t.Fatalf("capability status=%d", response.StatusCode)
	}
	if targetCalls.Load() != 0 {
		t.Fatal("redirect target called")
	}
}
