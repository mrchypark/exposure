package config

import (
	"strings"
	"testing"
)

func BenchmarkLoad(b *testing.B) {
	clearOptional := func(b *testing.B) {
		for _, k := range []string{
			"EXPOSURE_GRANT_GRPC_TARGET", "EXPOSURE_GRANT_GRPC_CA_FILE", "EXPOSURE_GRANT_GRPC_SERVER_NAME",
			"EXPOSURE_BUSINESS_GRPC_FILE", "EXPOSURE_STREAM_GRPC_FILE", "EXPOSURE_PROVIDER_TOKEN_FILE",
			"EXPOSURE_SINK_URL", "EXPOSURE_SINK_TOKEN", "EXPOSURE_SINK_TOKEN_FILE",
		} {
			b.Setenv(k, "")
		}
	}
	b.Run("proxy_http_learner_no_sink", func(b *testing.B) {
		clearOptional(b)
		b.Setenv("EXPOSURE_PROXY_ENABLED", "true")
		b.Setenv("EXPOSURE_GRANT_LEARNER_URL", "http://127.0.0.1:8080")
		b.Setenv("EXPOSURE_PROVIDER_AUTHORIZATION_MODE", "forward-user")
		b.Setenv("EXPOSURE_DATA_ADDR", ":8082")
		b.Setenv("EXPOSURE_ADMIN_ADDR", ":8080")
		b.Setenv("EXPOSURE_PROVIDER_ID", "example-data")
		b.Setenv("EXPOSURE_PEP_CLIENT_ID", "pep-example-data")
		b.Setenv("EXPOSURE_PROVIDER_ORIGIN", "https://api.example.com:9443")
		b.Setenv("EXPOSURE_EXPECTED_CATALOG_DIGEST", "sha256:"+strings.Repeat("a", 64))
		b.Setenv("EXPOSURE_GRANT_APP_AUTH_KEY", "app-secret")
		b.Setenv("EXPOSURE_AUTHN_LIMITER_KEY", "limiter-secret")
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := Load(); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("proxy_grpc_learner_with_sink", func(b *testing.B) {
		clearOptional(b)
		b.Setenv("EXPOSURE_PROXY_ENABLED", "true")
		b.Setenv("EXPOSURE_GRANT_GRPC_TARGET", "127.0.0.1:9090")
		b.Setenv("EXPOSURE_PROVIDER_AUTHORIZATION_MODE", "forward-user")
		b.Setenv("EXPOSURE_DATA_ADDR", ":8082")
		b.Setenv("EXPOSURE_ADMIN_ADDR", ":8080")
		b.Setenv("EXPOSURE_PROVIDER_ID", "example-data")
		b.Setenv("EXPOSURE_PEP_CLIENT_ID", "pep-example-data")
		b.Setenv("EXPOSURE_PROVIDER_ORIGIN", "https://api.example.com:9443")
		b.Setenv("EXPOSURE_EXPECTED_CATALOG_DIGEST", "sha256:"+strings.Repeat("a", 64))
		b.Setenv("EXPOSURE_GRANT_APP_AUTH_KEY", "app-secret")
		b.Setenv("EXPOSURE_AUTHN_LIMITER_KEY", "limiter-secret")
		b.Setenv("EXPOSURE_SINK_URL", "https://events.example.com/api/v1/internal/events")
		b.Setenv("EXPOSURE_SINK_TOKEN", "sink-token")
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := Load(); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkValidateFixedOrigin(b *testing.B) {
	cases := []struct {
		name  string
		input string
		valid bool
	}{
		{"dns", "https://api.example.svc.cluster.local:9443", true},
		{"ipv4", "http://127.0.0.1:8080", true},
		{"ipv6", "https://[2001:db8::1]:9443", true},
		{"invalid_path", "https://api.example.com/v1", false},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				err := validateFixedOrigin(tc.input)
				if (err == nil) != tc.valid {
					b.Fatalf("unexpected validation result for %q: %v", tc.input, err)
				}
			}
		})
	}
}

func BenchmarkValidateSinkURL(b *testing.B) {
	b.Run("valid", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := validateSinkURL("https://events.example.com/api/v1/internal/events"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("invalid", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := validateSinkURL("https://events.example.com/api/v1/events?secret=1"); err == nil {
				b.Fatal("expected invalid url")
			}
		}
	})
}
