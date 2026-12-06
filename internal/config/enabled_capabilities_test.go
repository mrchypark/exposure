package config

import (
	"strings"
	"testing"
)

func TestEnabledCapabilitiesConfiguration(t *testing.T) {
	setProxyOrigins(t)
	t.Setenv("EXPOSURE_ENABLED_CAPABILITIES", "users.list,blueprints_viewer.list,temporary_blueprints_list.view")
	c, err := Load()
	if err != nil || len(c.Proxy.EnabledCapabilities) != 3 || c.Proxy.EnabledCapabilities[1] != "blueprints_viewer.list" {
		t.Fatal("exact startup list lost native underscore IDs", err)
	}
	for _, raw := range []string{",", "users.list,users.list", " users.list", "users.list,", "users.*", "users?", strings.Repeat("a", 257), strings.Repeat("a", (33<<10)+1)} {
		t.Setenv("EXPOSURE_ENABLED_CAPABILITIES", raw)
		if _, err := Load(); err == nil {
			t.Fatal("noncanonical enabled list admitted")
		}
	}
	t.Setenv("EXPOSURE_ENABLED_CAPABILITIES", "")
	c, err = Load()
	if err != nil || len(c.Proxy.EnabledCapabilities) != 0 {
		t.Fatal("default ALL changed", err)
	}
	ids, err := capabilityIDsCSV("users.list,users.view")
	if err != nil {
		t.Fatal(err)
	}
	cfg := ProxyConfig{CredentialMode: "verified", AuthorizationMode: "service-token", UpstreamToken: "synthetic", ForwardedAuthorizationHeader: "X-Original-Credential", ForwardedAuthorizationCapabilities: ids, EnabledCapabilities: []string{"users.list"}}
	if cfg.ValidateUpstreamAuthorization() == nil {
		t.Fatal("forwarded capability escaped enabled subset")
	}
	cfg.EnabledCapabilities = ids
	if err := cfg.ValidateUpstreamAuthorization(); err != nil {
		t.Fatal(err)
	}
}
