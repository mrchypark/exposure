package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestForwardedAuthorizationHeaderConfiguration(t *testing.T) {
	setProxyOrigins(t)
	t.Setenv("EXPOSURE_CREDENTIAL_MODE", "verified")
	t.Setenv("EXPOSURE_CREDENTIAL_VERIFIERS_FILE", "/deployment/verifiers.json")
	t.Setenv("EXPOSURE_TRUSTED_GATEWAY_KEY", strings.Repeat("g", 32))
	t.Setenv("EXPOSURE_PROVIDER_AUTHORIZATION_MODE", "service-token")
	t.Setenv("EXPOSURE_AUTHORIZATION_CONTEXT", "false")
	t.Setenv("EXPOSURE_PROVIDER_TOKEN_HEADER", "")
	file := filepath.Join(t.TempDir(), "native-token")
	if err := os.WriteFile(file, []byte("synthetic-master\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPOSURE_PROVIDER_TOKEN_FILE", file)
	t.Setenv("EXPOSURE_FORWARDED_AUTHORIZATION_HEADER", "X-Original-Credential")
	t.Setenv("EXPOSURE_FORWARDED_AUTHORIZATION_CAPABILITIES", "directory.read,native.compose")
	cfg, err := Load()
	if err != nil || cfg.Proxy.ForwardedAuthorizationHeader != "X-Original-Credential" || cfg.Proxy.UpstreamToken != "synthetic-master" || len(cfg.Proxy.ForwardedAuthorizationCapabilities) != 2 {
		t.Fatal("startup lost independent provider/original credentials", err)
	}
	base := cfg.Proxy
	for _, csv := range []string{"", ",", "directory.read,", "directory.read,directory.read", " directory.read", "directory.*", "directory?", "[directory]", strings.Repeat("a", 513), strings.Repeat("a", (33<<10)+1)} {
		t.Setenv("EXPOSURE_FORWARDED_AUTHORIZATION_CAPABILITIES", csv)
		if _, err := Load(); err == nil {
			t.Fatal("invalid startup capability CSV admitted")
		}
	}
	t.Setenv("EXPOSURE_FORWARDED_AUTHORIZATION_CAPABILITIES", "directory.read,native.compose")
	missing := base
	missing.ForwardedAuthorizationHeader = ""
	if missing.ValidateUpstreamAuthorization() == nil {
		t.Fatal("capabilities without header admitted")
	}
	limit := base
	limit.ForwardedAuthorizationCapabilities = make([]string, 64)
	for i := range limit.ForwardedAuthorizationCapabilities {
		limit.ForwardedAuthorizationCapabilities[i] = strings.Repeat("a", i+1)
	}
	if err := limit.ValidateUpstreamAuthorization(); err != nil {
		t.Fatal("64 exact capability IDs rejected", err)
	}
	limit.ForwardedAuthorizationCapabilities = append(limit.ForwardedAuthorizationCapabilities, "one-more")
	if limit.ValidateUpstreamAuthorization() == nil {
		t.Fatal("65 capability IDs admitted")
	}
	for _, mode := range []string{"trusted", "goauthy", "rauthy"} {
		c := base
		c.CredentialMode = mode
		if c.ValidateUpstreamAuthorization() == nil {
			t.Fatal("unverified forwarding admitted", mode)
		}
	}
	for _, mode := range []string{"forward-user", "trusted-identity", ""} {
		c := base
		c.AuthorizationMode = mode
		if c.ValidateUpstreamAuthorization() == nil {
			t.Fatal("wrong upstream mode admitted", mode)
		}
	}
	for _, header := range []string{"Authorization", "Cookie", "Not-X-Header", "X-Grant-App-Auth-Key", "x-grant-subject", "X-Exposure-Actor", "X-Forwarded-Original", "X-Authz-Scope", "X-Organization-ID", "X-Operable-Subject", "X-Correlation-ID", "X-Bad_Header", "X-Bad\r\nHeader", strings.Repeat("x", 129)} {
		c := base
		c.ForwardedAuthorizationHeader = header
		if c.ValidateUpstreamAuthorization() == nil {
			t.Fatal("reserved/invalid header admitted", header)
		}
	}
	c := base
	c.ForwardedAuthorizationHeader = "X-Original-Credential"
	c.TrustedSubjectHeader = "x-original-credential"
	if c.ValidateUpstreamAuthorization() == nil {
		t.Fatal("identity collision admitted")
	}
	t.Setenv("EXPOSURE_PROVIDER_TOKEN_FILE", "")
	if _, err := Load(); err == nil {
		t.Fatal("missing native provider credential admitted")
	}
	t.Setenv("EXPOSURE_PROVIDER_TOKEN_FILE", file)
	t.Setenv("EXPOSURE_FORWARDED_AUTHORIZATION_HEADER", "")
	t.Setenv("EXPOSURE_FORWARDED_AUTHORIZATION_CAPABILITIES", "")
	cfg, err = Load()
	if err != nil || cfg.Proxy.ForwardedAuthorizationHeader != "" {
		t.Fatal("unset option changed startup", err)
	}
}
