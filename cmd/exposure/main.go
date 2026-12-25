package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/mrchypark/exposure/internal/capability"
	"github.com/mrchypark/exposure/internal/config"
	"github.com/mrchypark/exposure/internal/sink"
)

func main() {
	if err := run(); err != nil {
		slog.Error("exposure stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if !cfg.Proxy.Enabled {
		return fmt.Errorf("EXPOSURE_PROXY_ENABLED=true is required")
	}
	return runCapabilityProxy(cfg)
}

// runCapabilityProxy serves only the configured provider's pinned catalog.
func runCapabilityProxy(cfg config.Config) error {
	p, err := capability.New(cfg.Proxy, cfg.LearnerURL, proxyHTTPClient(cfg), cfg.MaxConcurrent)
	if err != nil {
		return err
	}
	eventSink := sink.New(cfg.Sink, nil)
	sinkClosed := false
	if eventSink != nil {
		p.SetSink(eventSink)
		defer func() {
			if sinkClosed {
				return
			}
			// Fallback close if startup fails before the graceful shutdown path.
			fallbackCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
			defer cancel()
			_ = eventSink.Close(fallbackCtx)
		}()
	}
	if cfg.LearnerGRPCTarget != "" {
		if err := p.ConfigureGRPCLearner(cfg.LearnerGRPCTarget, cfg.LearnerGRPCCAFile, cfg.LearnerGRPCServerName, cfg.DependencyTimeout); err != nil {
			return err
		}
		defer p.CloseGRPCLearner()
	}
	var business *capability.BusinessServer
	if cfg.BusinessGRPCFile != "" {
		business, err = p.NewBusinessServer(cfg.BusinessGRPCFile)
		if err != nil {
			return err
		}
		defer business.Close()
	}
	var stream *capability.StreamServer
	if cfg.StreamGRPCFile != "" {
		stream, err = p.NewStreamServer(cfg.StreamGRPCFile)
		if err != nil {
			return err
		}
		defer stream.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	refresh := func() {
		if err := p.Refresh(ctx); err != nil {
			slog.Warn("capability catalog unavailable", "error", err)
		}
	}
	refresh()
	var refreshWG sync.WaitGroup
	refreshWG.Add(1)
	go func() {
		defer refreshWG.Done()
		ticker := time.NewTicker(minDuration(cfg.DependencyTimeout, time.Second*30))
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refresh()
			}
		}
	}()
	data := &http.Server{Addr: cfg.Proxy.DataAddr, Handler: p.Handler(), ReadHeaderTimeout: cfg.ReadHeaderTimeout, ReadTimeout: cfg.ReadTimeout, WriteTimeout: cfg.WriteTimeout, IdleTimeout: cfg.IdleTimeout, MaxHeaderBytes: cfg.MaxHeaderBytes}
	admin := &http.Server{Addr: cfg.Proxy.AdminAddr, Handler: proxyAdmin(p, business, stream, eventSink), ReadHeaderTimeout: cfg.ReadHeaderTimeout, ReadTimeout: cfg.ReadTimeout, WriteTimeout: cfg.WriteTimeout, IdleTimeout: cfg.IdleTimeout, MaxHeaderBytes: cfg.MaxHeaderBytes}
	errs := make(chan error, 4)
	serve := func(s *http.Server) {
		ln, e := net.Listen("tcp", s.Addr)
		if e != nil {
			errs <- e
			return
		}
		errs <- s.Serve(ln)
	}
	go serve(data)
	go serve(admin)
	if business != nil {
		go func() { errs <- business.Serve() }()
	}
	if stream != nil {
		go func() { errs <- stream.Serve() }()
	}
	select {
	case err = <-errs:
		stop()
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	var (
		wg       sync.WaitGroup
		dataErr  error
		adminErr error
	)
	if business != nil {
		wg.Add(1)
		go func() { defer wg.Done(); business.Close() }()
	}
	if stream != nil {
		wg.Add(1)
		go func() { defer wg.Done(); stream.Close() }()
	}
	wg.Add(2)
	go func() { defer wg.Done(); dataErr = data.Shutdown(shutdown) }()
	go func() { defer wg.Done(); adminErr = admin.Shutdown(shutdown) }()
	wg.Wait()
	refreshWG.Wait()
	if eventSink != nil {
		sinkClosed = true
		sinkErr := eventSink.Close(shutdown)
		st := eventSink.Stats()
		if sinkErr != nil {
			slog.Warn("event sink flush incomplete", "enqueued", st.Enqueued, "sent", st.Sent, "dropped", st.Dropped, "failed", st.Failed, "error", sinkErr)
		} else {
			slog.Info("event sink flushed", "enqueued", st.Enqueued, "sent", st.Sent, "dropped", st.Dropped, "failed", st.Failed)
		}
	}
	if err != nil && errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return errors.Join(dataErr, adminErr, err)
}

func proxyAdmin(p *capability.Proxy, business *capability.BusinessServer, stream *capability.StreamServer, eventSink *sink.Sink) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	m.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !p.Ready() || (business != nil && !business.Ready(r.Context())) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"ready":false}`))
			return
		}
		_, _ = w.Write([]byte(`{"ready":true}`))
	})
	if stream != nil {
		m.HandleFunc("GET /stream-healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if !stream.Listening() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"listening":false}`))
				return
			}
			_, _ = w.Write([]byte(`{"listening":true}`))
		})
	}
	if eventSink != nil {
		m.HandleFunc("GET /sink-stats", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(eventSink.Stats())
		})
	}
	return m
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// The wildcard PEP transport never honors proxy environment variables, never
// decompresses, never redirects, and disables keep-alive retry opportunities.
// Each provider request is one send.
func proxyHTTPClient(cfg config.Config) *http.Client {
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext, ForceAttemptHTTP2: false, DisableCompression: true, DisableKeepAlives: true, ResponseHeaderTimeout: cfg.DependencyTimeout}
	return &http.Client{Timeout: cfg.DependencyTimeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
