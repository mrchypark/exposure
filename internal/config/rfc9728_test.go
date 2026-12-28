package config

import (
	"strings"
	"testing"
)

func TestLoadOAuthProtectedResourceMetadataURL(t *testing.T) {
	baseEnv := func(t *testing.T) {
		t.Helper()
		t.Setenv("EXPOSURE_PROXY_ENABLED", "true")
		t.Setenv("EXPOSURE_GRANT_LEARNER_URL", "https://grant.example.com")
		t.Setenv("EXPOSURE_PROVIDER_ID", "svc")
		t.Setenv("EXPOSURE_PEP_CLIENT_ID", "pep-1")
		t.Setenv("EXPOSURE_PROVIDER_ORIGIN", "https://api.internal.example")
		t.Setenv("EXPOSURE_EXPECTED_CATALOG_DIGEST", "sha256:"+strings.Repeat("a", 64))
		t.Setenv("EXPOSURE_GRANT_APP_AUTH_KEY", "app-key")
		t.Setenv("EXPOSURE_AUTHN_LIMITER_KEY", "limiter-key")
		t.Setenv("EXPOSURE_PROVIDER_AUTHORIZATION_MODE", "forward-user")
	}

	t.Run("default empty", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("EXPOSURE_OAUTH_PROTECTED_RESOURCE_METADATA_URL", "")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Proxy.OAuthProtectedResourceMetadataURL != "" {
			t.Fatalf("expected empty URL, got %q", cfg.Proxy.OAuthProtectedResourceMetadataURL)
		}
	})

	for _, valid := range []string{
		"https://api.example.com/.well-known/oauth-protected-resource",
		"https://api.example.com:8443/.well-known/oauth-protected-resource/v1",
		"http://127.0.0.1:8080/.well-known/oauth-protected-resource",
		"http://[::1]:8080/.well-known/oauth-protected-resource",
	} {
		t.Run("valid_"+valid, func(t *testing.T) {
			baseEnv(t)
			t.Setenv("EXPOSURE_OAUTH_PROTECTED_RESOURCE_METADATA_URL", valid)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("expected valid URL %q, got error: %v", valid, err)
			}
			if cfg.Proxy.OAuthProtectedResourceMetadataURL != valid {
				t.Fatalf("got %q, want %q", cfg.Proxy.OAuthProtectedResourceMetadataURL, valid)
			}
		})
	}

	for _, invalid := range []string{
		"http://api.example.com/.well-known/oauth-protected-resource",
		"http://localhost:8080/.well-known/oauth-protected-resource",
		"https://api.example.com/.well-known/oauth-protected-resource#frag",
		"https://api.example.com/.well-known/oauth-protected-resource?x=1",
		"https://user:pass@api.example.com/.well-known/oauth-protected-resource",
		`https://api.example.com/.well-known/oauth-protected-resource"`,
		" https://api.example.com/.well-known/oauth-protected-resource",
		"https://api.example.com/.well-known/oauth-protected-resource\r\nX-Injected: 1",
		"https://api.example.com/.well-known/oauth-protected-resource/",
		"https://api.example.com/" + strings.Repeat("a", 2048),
	} {
		t.Run("invalid_"+invalid, func(t *testing.T) {
			baseEnv(t)
			t.Setenv("EXPOSURE_OAUTH_PROTECTED_RESOURCE_METADATA_URL", invalid)
			if _, err := Load(); err == nil {
				t.Fatalf("expected error for invalid URL %q", invalid)
			}
		})
	}
}
