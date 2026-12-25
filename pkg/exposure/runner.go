// Package exposure provides the shared runtime entrypoint for both the
// external/sidecar binary (cmd/exposure) and the embedded in-process Grant PDP
// binary (cmd/exposure-inprocess).
package exposure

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
	"github.com/mrchypark/exposure/pkg/pdpbackend"
)

// InProcessOptions carries validated startup configuration for an embedded
// Grant pkg/pdp backend.
type InProcessOptions struct {
	ProviderID         string
	PEPClientID        string
	PartitionEndpoint  string
	PartitionToken     string
	DataDir            string
	RefreshInterval    time.Duration
	LongPollWait       time.Duration
	MaxStaleness       time.Duration
	AllowInsecureHTTP  bool
	JWKSURL            string
	JWTIssuer          string
	JWTAudience        string
	JWTClientID        string
	JWKSCacheTTLSecond uint64
	DependencyTimeout  time.Duration
}

// InProcessFactory constructs a live in-process PDP backend when the binary
// supports embedded Grant pkg/pdp mode. External builds pass nil.
type InProcessFactory func(ctx context.Context, opts InProcessOptions) (pdpbackend.Backend, error)

// Run loads configuration from the environment and runs the Exposure PEP server
// until SIGINT/SIGTERM or a fatal listener error.
func Run(factory InProcessFactory) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if !cfg.Proxy.Enabled {
		return fmt.Errorf("EXPOSURE_PROXY_ENABLED=true is required")
	}
	return RunConfig(cfg, factory)
}

// RunConfig runs the Exposure capability proxy with an already-loaded Config.
func RunConfig(cfg config.Config, factory InProcessFactory) error {
	p, err := capability.New(cfg.Proxy, cfg.LearnerURL, ProxyHTTPClient(cfg), cfg.MaxConcurrent)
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
			fallbackCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
			defer cancel()
			_ = eventSink.Close(fallbackCtx)
		}()
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if cfg.InProcess.Enabled() {
		if factory == nil {
			return fmt.Errorf("in-process PDP mode requires the exposure-inprocess build")
		}
		backend, err := factory(ctx, InProcessOptions{
			ProviderID:         cfg.Proxy.ProviderID,
			PEPClientID:        cfg.Proxy.PepClientID,
			PartitionEndpoint:  cfg.InProcess.PartitionEndpoint,
			PartitionToken:     cfg.InProcess.PartitionToken,
			DataDir:            cfg.InProcess.DataDir,
			RefreshInterval:    cfg.InProcess.RefreshInterval,
			LongPollWait:       cfg.InProcess.LongPollWait,
			MaxStaleness:       cfg.InProcess.MaxStaleness,
			AllowInsecureHTTP:  cfg.InProcess.AllowInsecureHTTP,
			JWKSURL:            cfg.InProcess.JWKSURL,
			JWTIssuer:          cfg.InProcess.JWTIssuer,
			JWTAudience:        cfg.InProcess.JWTAudience,
			JWTClientID:        cfg.InProcess.JWTClientID,
			JWKSCacheTTLSecond: cfg.InProcess.JWKSCacheTTLSecond,
			DependencyTimeout:  cfg.DependencyTimeout,
		})
		if err != nil {
			return err
		}
		p.SetBackend(backend)
		defer func() { _ = p.CloseBackend() }()
	} else if cfg.LearnerGRPCTarget != "" {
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
		ticker := time.NewTicker(minDuration(cfg.DependencyTimeout, 30*time.Second))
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
	admin := &http.Server{Addr: cfg.Proxy.AdminAddr, Handler: ProxyAdmin(p, business, stream, eventSink), ReadHeaderTimeout: cfg.ReadHeaderTimeout, ReadTimeout: cfg.ReadTimeout, WriteTimeout: cfg.WriteTimeout, IdleTimeout: cfg.IdleTimeout, MaxHeaderBytes: cfg.MaxHeaderBytes}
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

// ProxyAdmin builds the admin listener handler (/healthz, /readyz, /stream-healthz, /sink-stats).
func ProxyAdmin(p *capability.Proxy, business *capability.BusinessServer, stream *capability.StreamServer, eventSink *sink.Sink) http.Handler {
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

// ProxyHTTPClient constructs the hardened single-send PEP HTTP client.
func ProxyHTTPClient(cfg config.Config) *http.Client {
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext, ForceAttemptHTTP2: false, DisableCompression: true, DisableKeepAlives: true, ResponseHeaderTimeout: cfg.DependencyTimeout}
	return &http.Client{Timeout: cfg.DependencyTimeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
