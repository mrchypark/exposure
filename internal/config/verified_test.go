package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadVerifiedCredentialsAndBackend(t *testing.T) {
	for _, mode := range []string{"service-token", "trusted-identity"} {
		t.Run(mode, func(t *testing.T) {
			setProxyOrigins(t)
			t.Setenv("EXPOSURE_CREDENTIAL_MODE", "verified")
			t.Setenv("EXPOSURE_CREDENTIAL_VERIFIERS_FILE", "/deployment/verifiers.json")
			t.Setenv("EXPOSURE_TRUSTED_GATEWAY_KEY", strings.Repeat("g", 32))
			t.Setenv("EXPOSURE_TRUSTED_AUDIENCE", "gateway-client")
			t.Setenv("EXPOSURE_TRUSTED_CLIENT_ID", "gateway-client")
			t.Setenv("EXPOSURE_PROVIDER_AUTHORIZATION_MODE", mode)
			t.Setenv("EXPOSURE_AUTHORIZATION_CONTEXT", "false")
			t.Setenv("EXPOSURE_PROVIDER_TOKEN_FILE", "")
			t.Setenv("EXPOSURE_MAX_REQUEST_BYTES", "8388608")
			t.Setenv("EXPOSURE_MAX_RESPONSE_BYTES", "16777216")
			if mode == "service-token" {
				file := filepath.Join(t.TempDir(), "upstream-token")
				if err := os.WriteFile(file, []byte("synthetic-token\n"), 0600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("EXPOSURE_PROVIDER_TOKEN_FILE", file)
				t.Setenv("EXPOSURE_AUTHORIZATION_CONTEXT", "true")
			}
			cfg, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Proxy.CredentialVerifiersFile != "/deployment/verifiers.json" || cfg.Proxy.TrustedAudienceName() != "gateway-client" || cfg.Proxy.TrustedClientIDName() != "gateway-client" || cfg.Proxy.AuthorizationMode != mode || cfg.Proxy.AuthorizationContext != (mode == "service-token") || cfg.Proxy.MaxRequestBytes != 8<<20 || cfg.Proxy.MaxResponseBytes != 16<<20 {
				t.Fatal("startup configuration did not preserve explicit verifier/backend/limit settings")
			}
			if mode == "service-token" && cfg.Proxy.UpstreamToken != "synthetic-token" || mode == "trusted-identity" && cfg.Proxy.UpstreamToken != "" {
				t.Fatal("backend token configuration crossed modes")
			}
		})
	}
}

func TestVerifiedCredentialConfigurationFailsClosed(t *testing.T) {
	base := ProxyConfig{CredentialMode: "verified", CredentialVerifiersFile: "/deployment/verifiers.json", TrustedGatewayKey: strings.Repeat("g", 32), AuthorizationMode: "service-token", UpstreamToken: "synthetic-token", AuthorizationContext: true}
	for name, change := range map[string]func(*ProxyConfig){
		"missing verifier":      func(c *ProxyConfig) { c.CredentialVerifiersFile = "" },
		"short gateway key":     func(c *ProxyConfig) { c.TrustedGatewayKey = "short" },
		"missing backend token": func(c *ProxyConfig) { c.UpstreamToken = "" },
		"forward unverified token": func(c *ProxyConfig) {
			c.AuthorizationMode = "forward-user"
			c.UpstreamToken = ""
			c.AuthorizationContext = false
		},
		"context without service token":    func(c *ProxyConfig) { c.AuthorizationMode = "trusted-identity"; c.UpstreamToken = "" },
		"token with trusted upstream":      func(c *ProxyConfig) { c.AuthorizationMode = "trusted-identity"; c.AuthorizationContext = false },
		"verifier without verified mode":   func(c *ProxyConfig) { c.CredentialMode = "trusted" },
		"unsupported independent audience": func(c *ProxyConfig) { c.TrustedAudience = "business-resource"; c.TrustedClientID = "gateway-client" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := base
			change(&cfg)
			if cfg.ValidateUpstreamAuthorization() == nil && cfg.ValidateCredentialMode() == nil {
				t.Fatal("invalid credential/backend configuration accepted")
			}
		})
	}
}
