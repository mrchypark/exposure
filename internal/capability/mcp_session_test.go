package capability

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
)

func TestMCPSessionAllowlist(t *testing.T) {
	for _, name := range []string{"Mcp-Session-Id", "mCp-SeSsIoN-iD", "MCP-SESSION-ID"} {
		r := httptest.NewRequest("POST", "/mcp", nil)
		r.Header[name] = []string{"opaque"}
		if hasAlternateCredential(r, "authorized") {
			t.Fatalf("rejected %s", name)
		}
		out, err := forwardHeaders(r.Header, nil)
		if err != nil || len(out) != 0 {
			t.Fatalf("unlisted %s: %v %v", name, out, err)
		}
		out, err = forwardHeaders(r.Header, []string{"MCP-Session-Id"})
		if err != nil || out.Get("Mcp-Session-Id") != "opaque" {
			t.Fatalf("listed %s: %v %v", name, out, err)
		}
	}
}

func TestMCPSessionRejectAlternateCredentials(t *testing.T) {
	for _, name := range []string{"X-Mcp-Session-Id", "Mcp-Session-Id-Extra", "Mcp_Session_Id", "Session", "Cookie", "X-Api-Key", "Mcp-Session-Token", "mcp-session-id", "Mcp-Session-Id"} {
		r := httptest.NewRequest("POST", "/mcp", nil)
		r.Header = http.Header{"Mcp-Session-Id": {"opaque"}}
		r.Header[name] = append(r.Header[name], "other")
		if !hasAlternateCredential(r, "authorized") {
			t.Errorf("accepted additional %s", name)
		}
	}
}

func TestMCPSessionRejectCoalescedDuplicates(t *testing.T) {
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.Header.Set("Mcp-Session-Id", "opaque, other")
	if !hasAlternateCredential(r, "authorized") {
		t.Fatal("accepted comma-coalesced sessions")
	}
}

func TestMCPSessionPublicAuthnRejectsAllowlistedHeader(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("public auth request reached upstream")
	}))
	defer upstream.Close()
	cfg := config.ProxyConfig{Origin: upstream.URL, MaxRequestBytes: 1024, MaxResponseBytes: 1024,
		AuthnLimiterKey: "k", PublicAuthnGlobalCapacity: 10, PublicAuthnPeerCapacity: 10}
	p, err := New(cfg, upstream.URL, upstream.Client(), 1)
	if err != nil {
		t.Fatal(err)
	}
	p.active = &catalog{ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339), Capabilities: []capability{{
		Enabled: true, AccessMode: "public_authn", Method: http.MethodPost, PathTemplate: "/login",
		Query:    queryPolicy{Mode: "none"},
		Request:  requestPolicy{Body: "json", MaxBytes: 1024, ForwardHeaders: []string{"Content-Type", "Mcp-Session-Id"}},
		Response: responsePolicy{MaxBytes: 1024, Redirects: "deny"},
	}}}
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Mcp-Session-Id", "opaque")
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d, want 422", w.Code)
	}
}
