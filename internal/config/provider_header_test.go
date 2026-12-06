package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifiedProviderTokenHeaderConfiguration(t *testing.T) {
	setProxyOrigins(t)
	t.Setenv("EXPOSURE_CREDENTIAL_MODE", "verified")
	t.Setenv("EXPOSURE_CREDENTIAL_VERIFIERS_FILE", "/deployment/verifiers.json")
	t.Setenv("EXPOSURE_TRUSTED_GATEWAY_KEY", strings.Repeat("g", 32))
	t.Setenv("EXPOSURE_PROVIDER_AUTHORIZATION_MODE", "trusted-identity")
	t.Setenv("EXPOSURE_AUTHORIZATION_CONTEXT", "false")
	t.Setenv("EXPOSURE_FORWARDED_AUTHORIZATION_HEADER", "")
	t.Setenv("EXPOSURE_PROVIDER_TOKEN_HEADER", "X-Grant-App-Auth-Key")
	file := filepath.Join(t.TempDir(), "provider-token")
	if err := os.WriteFile(file, []byte("synthetic-provider-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPOSURE_PROVIDER_TOKEN_FILE", file)
	cfg, err := Load()
	if err != nil || cfg.Proxy.UpstreamTokenHeader != "X-Grant-App-Auth-Key" || cfg.Proxy.UpstreamToken != "synthetic-provider-token" {
		t.Fatal("fixed provider token header startup failed", err)
	}
	t.Setenv("EXPOSURE_PROVIDER_TOKEN_FILE", "")
	if _, err := Load(); err == nil {
		t.Fatal("missing provider credential admitted")
	}
	base := cfg.Proxy
	for name, change := range map[string]func(*ProxyConfig){
		"missing secret":   func(c *ProxyConfig) { c.UpstreamToken = "" },
		"whitespace":       func(c *ProxyConfig) { c.UpstreamToken = "bad\nsecret" },
		"control byte":     func(c *ProxyConfig) { c.UpstreamToken = "bad\x00secret" },
		"oversized secret": func(c *ProxyConfig) { c.UpstreamToken = strings.Repeat("s", 513) },
		"unverified":       func(c *ProxyConfig) { c.CredentialMode = "trusted" },
		"service token":    func(c *ProxyConfig) { c.AuthorizationMode = "service-token" },
		"forward user":     func(c *ProxyConfig) { c.AuthorizationMode = "forward-user" },
		"context":          func(c *ProxyConfig) { c.AuthorizationContext = true },
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			change(&c)
			if c.ValidateUpstreamAuthorization() == nil && c.ValidateCredentialMode() == nil {
				t.Fatal("unsafe provider token header admitted")
			}
		})
	}
	for _, header := range []string{"Authorization", "X-Grant-Gateway-Key", "X-Grant-Subject", "X-Grant-Client-ID", "X-Exposure-Subject", "X-Forwarded-Authorization", "X-Authz-Scope", "X-Organization-ID", "X-Operable-Subject", "X-Correlation-ID", "X-Bad\r\nHeader", "X-Bad_Header"} {
		c := base
		c.UpstreamTokenHeader = header
		if c.ValidateUpstreamAuthorization() == nil {
			t.Fatal("reserved provider token header admitted", header)
		}
	}
}
