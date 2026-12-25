package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadSinkDisabledByDefault(t *testing.T) {
	setProxyOrigins(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Sink.Enabled() {
		t.Fatalf("expected sink disabled when EXPOSURE_SINK_URL is empty, got %+v", cfg.Sink)
	}
}

func TestLoadSinkDefaultsAndOptionalToken(t *testing.T) {
	setProxyOrigins(t)
	t.Setenv("EXPOSURE_SINK_URL", "https://events.example.com/api/v1/internal/events")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Sink.Enabled() {
		t.Fatal("expected sink enabled")
	}
	if cfg.Sink.Token != "" {
		t.Fatalf("expected empty optional token, got %q", cfg.Sink.Token)
	}
	if cfg.Sink.Kind != "audit" || !cfg.Sink.IncludeDenies || cfg.Sink.BufferSize != 1024 || cfg.Sink.BatchSize != 64 || cfg.Sink.FlushInterval != time.Second || cfg.Sink.Timeout != 5*time.Second {
		t.Fatalf("unexpected defaults: %+v", cfg.Sink)
	}
	if len(cfg.Sink.Methods) != 4 {
		t.Fatalf("unexpected default methods: %v", cfg.Sink.Methods)
	}
}

func TestLoadSinkTokenFileAndOverrides(t *testing.T) {
	setProxyOrigins(t)
	tokPath := filepath.Join(t.TempDir(), "sink.token")
	if err := os.WriteFile(tokPath, []byte("file-sink-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPOSURE_SINK_URL", "http://127.0.0.1:8099/events")
	t.Setenv("EXPOSURE_SINK_TOKEN_FILE", tokPath)
	t.Setenv("EXPOSURE_SINK_KIND", "access")
	t.Setenv("EXPOSURE_SINK_METHODS", "*")
	t.Setenv("EXPOSURE_SINK_INCLUDE_DENIES", "false")
	t.Setenv("EXPOSURE_SINK_BUFFER_SIZE", "256")
	t.Setenv("EXPOSURE_SINK_BATCH_SIZE", "32")
	t.Setenv("EXPOSURE_SINK_FLUSH_INTERVAL", "250ms")
	t.Setenv("EXPOSURE_SINK_TIMEOUT", "2s")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Sink.Token != "file-sink-token" || cfg.Sink.Kind != "access" || cfg.Sink.IncludeDenies || cfg.Sink.BufferSize != 256 || cfg.Sink.BatchSize != 32 || cfg.Sink.FlushInterval != 250*time.Millisecond || cfg.Sink.Timeout != 2*time.Second {
		t.Fatalf("unexpected sink config: %+v", cfg.Sink)
	}
}

func TestLoadSinkRejectsInvalidSettings(t *testing.T) {
	emptyTok := filepath.Join(t.TempDir(), "empty.token")
	if err := os.WriteFile(emptyTok, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"query in url", map[string]string{"EXPOSURE_SINK_URL": "https://events.example.com/events?a=1"}},
		{"userinfo in url", map[string]string{"EXPOSURE_SINK_URL": "https://user:pass@events.example.com/events"}},
		{"dot segment in url", map[string]string{"EXPOSURE_SINK_URL": "https://events.example.com/../events"}},
		{"uppercase scheme", map[string]string{"EXPOSURE_SINK_URL": "HTTP://127.0.0.1:8099/events"}},
		{"trailing hash", map[string]string{"EXPOSURE_SINK_URL": "https://events.example.com/events#"}},
		{"encoded slash", map[string]string{"EXPOSURE_SINK_URL": "https://events.example.com/a%2fb"}},
		{"double slash", map[string]string{"EXPOSURE_SINK_URL": "https://events.example.com//events"}},
		{"trailing slash", map[string]string{"EXPOSURE_SINK_URL": "https://events.example.com/events/"}},
		{"non-rfc3986 path char", map[string]string{"EXPOSURE_SINK_URL": `https://events.example.com/events/<bad>`}},
		{"octal ipv4 origin", map[string]string{"EXPOSURE_SINK_URL": "http://0177.0.0.1:8099/events"}},
		{"shorthand ipv4 origin", map[string]string{"EXPOSURE_SINK_URL": "http://127.1:8099/events"}},
		{"integer ipv4 origin", map[string]string{"EXPOSURE_SINK_URL": "http://2130706433:8099/events"}},
		{"both token and token file", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_TOKEN": "a", "EXPOSURE_SINK_TOKEN_FILE": "/tmp/nonexistent"}},
		{"empty token file", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_TOKEN_FILE": emptyTok}},
		{"plaintext token to non-loopback", map[string]string{"EXPOSURE_SINK_URL": "http://events.example.com/events", "EXPOSURE_SINK_TOKEN": "secret"}},
		{"control char in token", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_TOKEN": "bad\ttoken"}},
		{"invalid include denies", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_INCLUDE_DENIES": "yes"}},
		{"invalid buffer size", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_BUFFER_SIZE": "0"}},
		{"batch exceeds buffer", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_BUFFER_SIZE": "4", "EXPOSURE_SINK_BATCH_SIZE": "8"}},
		{"invalid method", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_METHODS": "POST,123"}},
		{"empty csv segment", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_METHODS": "POST,,DELETE"}},
		{"mixed wildcard method", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_METHODS": "POST,*"}},
		{"invalid kind", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_KIND": "bad kind"}},
		{"flush interval too small", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_FLUSH_INTERVAL": "1ms"}},
		{"timeout too small", map[string]string{"EXPOSURE_SINK_URL": "http://127.0.0.1:8099/events", "EXPOSURE_SINK_TIMEOUT": "10ms"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setProxyOrigins(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			if _, err := Load(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
