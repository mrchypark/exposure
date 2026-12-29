package capability

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
)

func TestOAuthDiscoveryProbe(t *testing.T) {
	const metadata = "https://api.example.com/.well-known/oauth-protected-resource"
	for _, tc := range []struct {
		name string
		want int
	}{
		{"empty", 401}, {"no metadata", 422}, {"unknown route", 404}, {"public", 422}, {"PUT", 422},
		{"MCP session with JSON", 401},
		{"authorization", 422}, {"empty authorization", 422}, {"cookie", 422}, {"alternate", 422},
		{"query", 422}, {"nonempty", 422}, {"unknown length", 422}, {"chunked", 422}, {"zero length with reader", 422},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.ProxyConfig{Origin: "http://127.0.0.1", AuthorizationMode: "forward-user", OAuthProtectedResourceMetadataURL: metadata, MaxRequestBytes: 1024, MaxResponseBytes: 1024, AuthnLimiterKey: "k", PublicAuthnGlobalCapacity: 10, PublicAuthnPeerCapacity: 10}
			if tc.name == "no metadata" {
				cfg.OAuthProtectedResourceMetadataURL = ""
			}
			p, err := New(cfg, cfg.Origin, http.DefaultClient, 1)
			if err != nil {
				t.Fatal(err)
			}
			cap := capability{Enabled: true, AccessMode: "authorized", Method: http.MethodPost, PathTemplate: "/items", Query: queryPolicy{Mode: "none"}, Request: requestPolicy{Body: "json", MaxBytes: 1024}}
			req := httptest.NewRequest(http.MethodPost, "/items", nil)
			switch tc.name {
			case "MCP session with JSON":
				cap.PathTemplate = "/mcp"
				cap.Resource = &resource{ID: extractor{Kind: "constant", Value: "mcp"}}
				req = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list","id":1}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Mcp-Session-Id", "sess-1")
			case "unknown route":
				req = httptest.NewRequest(http.MethodPost, "/other", nil)
			case "public":
				cap.AccessMode = "public_authn"
			case "PUT":
				cap.Method = http.MethodPut
				req.Method = http.MethodPut
			case "authorization":
				req.Header.Set("Authorization", "Bearer test")
			case "empty authorization":
				req.Header.Set("Authorization", "")
			case "cookie":
				req.Header.Set("Cookie", "session=test")
			case "alternate":
				req.Header.Set("X-API-Key", "test")
			case "query":
				req.URL.RawQuery = "bad=value"
			case "unknown length":
				req.ContentLength = -1
			case "chunked":
				req.TransferEncoding = []string{"chunked"}
			case "nonempty", "zero length with reader":
				req = httptest.NewRequest(http.MethodPost, "/items", strings.NewReader("{"))
				if tc.name == "zero length with reader" {
					req.ContentLength = 0
				}
			}
			p.active = &catalog{ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339), Capabilities: []capability{cap}}
			w := httptest.NewRecorder()
			p.Handler().ServeHTTP(w, req)
			wantHeader := ""
			if tc.want == 401 {
				wantHeader = `Bearer resource_metadata="` + metadata + `"`
			}
			if got := w.Header().Get("WWW-Authenticate"); w.Code != tc.want || got != wantHeader {
				t.Fatalf("got %d %q, want %d %q", w.Code, got, tc.want, wantHeader)
			}
		})
	}
}
