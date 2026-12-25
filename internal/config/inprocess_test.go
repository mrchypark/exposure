package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadInProcessConfig(t *testing.T) {
	t.Setenv("EXPOSURE_PROXY_ENABLED", "true")
	t.Setenv("EXPOSURE_GRANT_LEARNER_URL", "")
	t.Setenv("EXPOSURE_GRANT_GRPC_TARGET", "")
	t.Setenv("EXPOSURE_PROVIDER_AUTHORIZATION_MODE", "forward-user")
	t.Setenv("EXPOSURE_DATA_ADDR", ":8082")
	t.Setenv("EXPOSURE_ADMIN_ADDR", ":8080")
	t.Setenv("EXPOSURE_PROVIDER_ID", "example-data")
	t.Setenv("EXPOSURE_PEP_CLIENT_ID", "pep-example-data")
	t.Setenv("EXPOSURE_PROVIDER_ORIGIN", "https://api.example.com:9443")
	t.Setenv("EXPOSURE_EXPECTED_CATALOG_DIGEST", "sha256:"+strings.Repeat("a", 64))
	t.Setenv("EXPOSURE_AUTHN_LIMITER_KEY", "limiter-key")

	tokFile := filepath.Join(t.TempDir(), "part.token")
	if err := os.WriteFile(tokFile, []byte("part-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPOSURE_GRANT_PARTITION_ENDPOINT", "https://grant.example.com/partition")
	t.Setenv("EXPOSURE_GRANT_PARTITION_TOKEN_FILE", tokFile)
	t.Setenv("EXPOSURE_JWT_JWKS_URL", "https://auth.example.com/oidc/jwks.json")
	t.Setenv("EXPOSURE_JWT_ISSUER", "https://auth.example.com")
	t.Setenv("EXPOSURE_JWT_AUDIENCE", "https://api.example.com")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.InProcess.Enabled() {
		t.Fatal("expected InProcess enabled")
	}
	if cfg.InProcess.PartitionToken != "part-secret" {
		t.Fatalf("PartitionToken=%q, want part-secret", cfg.InProcess.PartitionToken)
	}
}

func TestLoadInProcessConfigRejectsConflictsAndInvalidStaleness(t *testing.T) {
	base := func(t *testing.T) {
		t.Helper()
		t.Setenv("EXPOSURE_PROXY_ENABLED", "true")
		t.Setenv("EXPOSURE_GRANT_LEARNER_URL", "")
		t.Setenv("EXPOSURE_PROVIDER_AUTHORIZATION_MODE", "forward-user")
		t.Setenv("EXPOSURE_DATA_ADDR", ":8082")
		t.Setenv("EXPOSURE_ADMIN_ADDR", ":8080")
		t.Setenv("EXPOSURE_PROVIDER_ID", "example-data")
		t.Setenv("EXPOSURE_PEP_CLIENT_ID", "pep-example-data")
		t.Setenv("EXPOSURE_PROVIDER_ORIGIN", "https://api.example.com:9443")
		t.Setenv("EXPOSURE_EXPECTED_CATALOG_DIGEST", "sha256:"+strings.Repeat("a", 64))
		t.Setenv("EXPOSURE_AUTHN_LIMITER_KEY", "limiter-key")
		t.Setenv("EXPOSURE_GRANT_PARTITION_ENDPOINT", "https://grant.example.com/partition")
		t.Setenv("EXPOSURE_JWT_JWKS_URL", "https://auth.example.com/oidc/jwks.json")
		t.Setenv("EXPOSURE_JWT_ISSUER", "https://auth.example.com")
	}

	t.Run("combined_with_learner_url", func(t *testing.T) {
		base(t)
		t.Setenv("EXPOSURE_GRANT_LEARNER_URL", "http://127.0.0.1:8080")
		if _, err := Load(); err == nil {
			t.Fatal("expected conflict error")
		}
	})
	t.Run("staleness_too_small", func(t *testing.T) {
		base(t)
		t.Setenv("EXPOSURE_GRANT_PARTITION_REFRESH_INTERVAL", "10s")
		t.Setenv("EXPOSURE_GRANT_PARTITION_LONG_POLL_WAIT", "10s")
		t.Setenv("EXPOSURE_GRANT_PARTITION_MAX_STALENESS", "15s")
		if _, err := Load(); err == nil {
			t.Fatal("expected staleness error")
		}
	})
	t.Run("missing_jwt_issuer", func(t *testing.T) {
		base(t)
		t.Setenv("EXPOSURE_JWT_ISSUER", "")
		if _, err := Load(); err == nil {
			t.Fatal("expected missing issuer error")
		}
	})
}
