package main

import (
	"log/slog"
	"net/http"
	"os"

	"github.com/mrchypark/exposure/internal/capability"
	"github.com/mrchypark/exposure/internal/config"
	"github.com/mrchypark/exposure/internal/sink"
	"github.com/mrchypark/exposure/pkg/exposure"
)

func main() {
	if err := run(); err != nil {
		slog.Error("exposure stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	return exposure.Run(nil)
}

func runCapabilityProxy(cfg config.Config) error {
	return exposure.RunConfig(cfg, nil)
}

func proxyAdmin(p *capability.Proxy, business *capability.BusinessServer, stream *capability.StreamServer, eventSink *sink.Sink) http.Handler {
	return exposure.ProxyAdmin(p, business, stream, eventSink)
}

func proxyHTTPClient(cfg config.Config) *http.Client {
	return exposure.ProxyHTTPClient(cfg)
}
