package capability

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mrchypark/exposure/internal/config"
)

func TestRFC9728WWWAuthenticateHeader(t *testing.T) {
	const metaURL = "https://api.example.com/.well-known/oauth-protected-resource"

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	const contractDigest = "sha256:e24b65bb4c4e37a170ed8fabcf94bab2111861b1b6d220395d5274f22f0bdf42"
	const catDigest = "sha256:833587bd54c6af1c79f7c56955fc5289d1b01a4e69d8462463afed85cc9caa0b"
	grantSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(grantCatalogVector(contractDigest, catDigest, false)))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer grantSrv.Close()

	makeProxy := func(t *testing.T, resourceMetadataURL string) *Proxy {
		t.Helper()
		cfg := config.ProxyConfig{
			Enabled:                           true,
			AuthorizationMode:                 "forward-user",
			ProviderID:                        "provider",
			PepClientID:                       "pep",
			Origin:                            upstream.URL,
			ExpectedCatalogDigest:             catDigest,
			AppAuthKey:                        "app-key",
			AuthnLimiterKey:                   "limiter-key",
			OAuthProtectedResourceMetadataURL: resourceMetadataURL,
			MaxRequestBytes:                   1 << 20,
			MaxResponseBytes:                  1 << 20,
			PublicAuthnGlobalCapacity:         64,
			PublicAuthnPeerCapacity:           8,
		}
		p, err := New(cfg, grantSrv.URL, grantSrv.Client(), 8)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := p.Refresh(context.Background()); err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		return p
	}

	t.Run("default bare Bearer on 401", func(t *testing.T) {
		p := makeProxy(t, "")
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/items/123", nil)
		p.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", w.Code)
		}
		if got := w.Header().Get("WWW-Authenticate"); got != "Bearer" {
			t.Fatalf("WWW-Authenticate = %q, want %q", got, "Bearer")
		}
	})

	t.Run("configured resource_metadata on missing bearer 401", func(t *testing.T) {
		p := makeProxy(t, metaURL)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/items/123", nil)
		p.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", w.Code)
		}
		want := `Bearer resource_metadata="` + metaURL + `"`
		if got := w.Header().Get("WWW-Authenticate"); got != want {
			t.Fatalf("WWW-Authenticate = %q, want %q", got, want)
		}
	})

	t.Run("configured resource_metadata on Grant 401", func(t *testing.T) {
		p := makeProxy(t, metaURL)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/items/123", nil)
		req.Header.Set("Authorization", "Bearer expired-token")
		req.Header.Set("X-Organization-ID", "org-1")
		p.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", w.Code)
		}
		want := `Bearer resource_metadata="` + metaURL + `"`
		if got := w.Header().Get("WWW-Authenticate"); got != want {
			t.Fatalf("WWW-Authenticate = %q, want %q", got, want)
		}
	})

	t.Run("non-401 does not set WWW-Authenticate", func(t *testing.T) {
		p := makeProxy(t, metaURL)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/unknown", nil)
		p.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", w.Code)
		}
		if got := w.Header().Get("WWW-Authenticate"); got != "" {
			t.Fatalf("expected empty WWW-Authenticate on 404, got %q", got)
		}
	})

	t.Run("New fails closed on invalid resource metadata URL", func(t *testing.T) {
		cfg := config.ProxyConfig{
			Enabled:                           true,
			AuthorizationMode:                 "forward-user",
			Origin:                            upstream.URL,
			OAuthProtectedResourceMetadataURL: "http://remote.example.com/.well-known/oauth-protected-resource",
		}
		if _, err := New(cfg, grantSrv.URL, grantSrv.Client(), 8); err == nil {
			t.Fatal("expected New to reject non-loopback http resource_metadata URL")
		}
	})
}
