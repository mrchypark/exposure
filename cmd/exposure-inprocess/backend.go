package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/mrchypark/exposure/pkg/exposure"
	"github.com/mrchypark/exposure/pkg/pdpbackend"
	"github.com/mrchypark/grant/pkg/pdp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func pdpErrorToGRPC(err error) error {
	if err == nil {
		return nil
	}
	switch pdp.ErrorStatus(err) {
	case http.StatusUnauthorized:
		return status.Error(codes.Unauthenticated, "unauthorized")
	case http.StatusForbidden:
		return status.Error(codes.PermissionDenied, "forbidden")
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return status.Error(codes.InvalidArgument, "invalid argument")
	case http.StatusPreconditionFailed, http.StatusConflict:
		return status.Error(codes.FailedPrecondition, "precondition failed")
	case http.StatusGatewayTimeout:
		return status.Error(codes.DeadlineExceeded, "timeout")
	default:
		return status.Error(codes.Unavailable, "unavailable")
	}
}

type inProcessBackend struct {
	learner      *pdp.Learner
	pdp          *pdp.PDP
	maxStaleness time.Duration
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	closeOnce    sync.Once
}

func openInProcessBackend(parent context.Context, opts exposure.InProcessOptions) (pdpbackend.Backend, error) {
	learner, err := pdp.Open(pdp.Config{
		Endpoint:          opts.PartitionEndpoint,
		Token:             opts.PartitionToken,
		ProviderID:        opts.ProviderID,
		RefreshInterval:   opts.RefreshInterval,
		LongPollWait:      opts.LongPollWait,
		DataDir:           opts.DataDir,
		AllowInsecureHTTP: opts.AllowInsecureHTTP,
	})
	if err != nil {
		return nil, fmt.Errorf("open in-process partition learner: %w", err)
	}

	jwksClient := &http.Client{
		Timeout: opts.DependencyTimeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   3 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ResponseHeaderTimeout: opts.DependencyTimeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	verifier, err := pdp.NewJWKSVerifier(pdp.JWTConfig{
		JWKSURL:             opts.JWKSURL,
		Issuer:              opts.JWTIssuer,
		Audience:            opts.JWTAudience,
		ClientID:            opts.JWTClientID,
		JWKSCacheTTLSeconds: opts.JWKSCacheTTLSecond,
	}, jwksClient)
	if err != nil {
		_ = learner.Close()
		return nil, fmt.Errorf("init in-process JWKS verifier: %w", err)
	}

	engine, err := pdp.New(learner, verifier, pdp.PDPConfig{
		PEPClientID:  opts.PEPClientID,
		MaxStaleness: opts.MaxStaleness,
	})
	if err != nil {
		_ = learner.Close()
		return nil, fmt.Errorf("init in-process PDP: %w", err)
	}

	// Best-effort initial sync before serving.
	syncCtx, syncCancel := context.WithTimeout(parent, opts.DependencyTimeout)
	if err := learner.Sync(syncCtx); err != nil {
		slog.Warn("initial in-process partition sync failed", "error", err)
	}
	syncCancel()

	runCtx, cancel := context.WithCancel(parent)
	b := &inProcessBackend{
		learner:      learner,
		pdp:          engine,
		maxStaleness: opts.MaxStaleness,
		cancel:       cancel,
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		if err := learner.RunRefresh(runCtx, opts.RefreshInterval); err != nil && runCtx.Err() == nil {
			slog.Warn("in-process partition refresh stopped", "error", err)
		}
	}()
	return b, nil
}

func (b *inProcessBackend) HTTPCatalog(ctx context.Context, providerID string) ([]byte, error) {
	cat, err := b.pdp.ActiveHttpCapabilityCatalog(ctx, providerID)
	if err != nil {
		return nil, err
	}
	return json.Marshal(cat)
}

func (b *inProcessBackend) DecideHTTP(ctx context.Context, evidence []byte, auth, org string) ([]byte, int, error) {
	var in pdp.HTTPDecisionInput
	if err := json.Unmarshal(evidence, &in); err != nil {
		return nil, 400, err
	}
	dec, err := b.pdp.DecideHttpCapability(ctx, auth, org, in)
	if err != nil {
		return nil, pdp.ErrorStatus(err), err
	}
	out, err := json.Marshal(dec)
	if err != nil {
		return nil, 500, err
	}
	return out, 0, nil
}

func (b *inProcessBackend) GRPCCatalog(ctx context.Context, providerID string) ([]byte, error) {
	cat, err := b.pdp.ActiveGRPCCapabilityCatalog(ctx, providerID)
	if err != nil {
		return nil, err
	}
	return json.Marshal(cat)
}

func (b *inProcessBackend) DecideGRPC(ctx context.Context, evidence []byte, auth, org string) ([]byte, error) {
	var in pdp.GRPCDecisionInput
	if err := json.Unmarshal(evidence, &in); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid evidence")
	}
	dec, err := b.pdp.DecideGRPCCapability(ctx, auth, org, in)
	if err != nil {
		return nil, pdpErrorToGRPC(err)
	}
	return json.Marshal(dec)
}

func (b *inProcessBackend) BatchCheckProviderUser(ctx context.Context, providerID string, checks []byte, auth, org string) ([]byte, error) {
	var req struct {
		Checks []pdp.ApplicationCheck `json:"checks"`
	}
	if err := json.Unmarshal(checks, &req); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid checks payload")
	}
	res, err := b.pdp.UserBatchCheck(ctx, auth, org, providerID, req.Checks)
	if err != nil {
		return nil, pdpErrorToGRPC(err)
	}
	return json.Marshal(res)
}

func (b *inProcessBackend) BatchCheckUserDirect(ctx context.Context, providerID string, checks []pdpbackend.UserCheck, auth, org string) ([]bool, error) {
	if len(checks) == 0 {
		return nil, nil
	}
	mapped := make([]pdp.ApplicationCheck, len(checks))
	for i, c := range checks {
		mapped[i] = pdp.ApplicationCheck{
			Action: c.Action,
			Resource: pdp.AuthorizationResource{
				ProviderID:   providerID,
				ResourceType: c.ResourceType,
				ID:           c.ResourceID,
			},
		}
	}
	res, err := b.pdp.UserBatchCheck(ctx, auth, org, providerID, mapped)
	if err != nil {
		return nil, pdpErrorToGRPC(err)
	}
	if res.PEPPolicyRevision <= 0 || len(res.Results) != len(checks) {
		return nil, status.Error(codes.Unavailable, "incomplete batch check result")
	}
	out := make([]bool, len(checks))
	for i, r := range res.Results {
		if r.Reason == "" {
			return nil, status.Error(codes.Unavailable, "missing decision reason")
		}
		out[i] = r.Allowed
	}
	return out, nil
}

func (b *inProcessBackend) ResolveRecordScope(ctx context.Context, auth, org, providerID, capabilityID string, capabilityVersion uint64) (*pdpbackend.ScopeSnapshot, error) {
	snap, err := b.pdp.ResolveRecordScope(ctx, auth, org, providerID, capabilityID, capabilityVersion)
	if err != nil || snap == nil {
		return nil, err
	}
	return &pdpbackend.ScopeSnapshot{
		Slot:               snap.Slot(),
		NextWindowBoundary: snap.NextWindowBoundary(),
		ContainerAllowed:   snap.ContainerAllowed(),
		SortedIDs:          snap.SortedIDs(),
		Contains:           snap.Contains,
	}, nil
}

func (b *inProcessBackend) IsFresh() bool {
	return b.learner.IsFresh(b.maxStaleness)
}

func (b *inProcessBackend) Close() error {
	var closeErr error
	b.closeOnce.Do(func() {
		b.cancel()
		b.wg.Wait()
		closeErr = b.learner.Close()
	})
	return closeErr
}
