package capability

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
	"github.com/mrchypark/exposure/internal/pdppb"
	"github.com/mrchypark/exposure/internal/sink"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

// --- Micro-benchmarks: routing, parsing, validation, digests ---

func BenchmarkFindCapability(b *testing.B) {
	for _, n := range []int{4, 64} {
		b.Run(fmt.Sprintf("routes_%d", n), func(b *testing.B) {
			caps := make([]capability, 0, n)
			action := "item.read"
			for i := 0; i < n; i++ {
				caps = append(caps, capability{
					CapabilityID: fmt.Sprintf("cap.%d", i),
					Version:      1,
					Enabled:      true,
					AccessMode:   "authorized",
					Method:       http.MethodGet,
					PathTemplate: fmt.Sprintf("/v1/group-%d/workspaces/{workspaceId}/items/{id}", i),
					ActionID:     &action,
				})
			}
			targetPath := fmt.Sprintf("/v1/group-%d/workspaces/ws-42/items/item-99", n-1)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				c, m := findCapability(caps, http.MethodGet, targetPath)
				if c == nil || m["id"] != "item-99" {
					b.Fatal("capability not matched")
				}
			}
		})
	}
}

func BenchmarkValidateIncomingPath(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "/v1/workspaces/ws-42/items/item-99", nil)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := validateIncomingPath(req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCanonicalQuery(b *testing.B) {
	b.Run("none", func(b *testing.B) {
		policy := queryPolicy{Mode: "none"}
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := canonicalQuery("", policy); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("exact_3_params", func(b *testing.B) {
		policy := queryPolicy{
			Mode: "exact",
			Parameters: []queryParam{
				{Name: "limit", Format: "uint"},
				{Name: "offset", Format: "uint"},
				{Name: "tag", Format: "asciiToken"},
			},
		}
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := canonicalQuery("tag=alpha&offset=20&limit=50", policy); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkValidateBearerValue(b *testing.B) {
	tok := "Bearer eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9." + strings.Repeat("a", 128) + "." + strings.Repeat("b", 86)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := validateBearerValue(tok); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkExtractBearerAndOrg(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "/items/item-1", nil)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 160))
	req.Header.Set("X-Organization-ID", "org-1")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := extractBearerAndOrg(req, false); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCredentialDigest(b *testing.B) {
	auth := "Bearer " + strings.Repeat("a", 180)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if d := credentialDigest(auth); len(d) != 71 {
			b.Fatalf("unexpected digest: %q", d)
		}
	}
}

func BenchmarkRejectDuplicateJSONKeys(b *testing.B) {
	small := []byte(`{"allowed":true,"reason":"rbac","providerId":"prov-1","pepClientId":"pep-1","wireVersion":2,"pepPolicyRevision":7,"principalDigest":"` + strings.Repeat("a", 64) + `"}`)
	var items []map[string]any
	for i := 0; i < 40; i++ {
		items = append(items, map[string]any{
			"id": fmt.Sprintf("item-%03d", i), "name": "example", "nested": map[string]any{"a": i, "b": true},
		})
	}
	medium, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})

	b.Run("256B", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := rejectDuplicateJSONKeys(small); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("4KB", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := rejectDuplicateJSONKeys(medium); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkHasCaseAliasedPolicyKey(b *testing.B) {
	payload := []byte(`{"wireVersion":2,"pepPolicyRevision":7,"allowed":true,"reason":"rbac","providerId":"prov-1","principalDigest":"` + strings.Repeat("a", 64) + `"}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		aliased, fallback := hasCaseAliasedPolicyKey(payload)
		if aliased || fallback {
			b.Fatalf("unexpected aliased=%v fallback=%v", aliased, fallback)
		}
	}
}

func BenchmarkVerifyBusinessReceipt(b *testing.B) {
	now := time.Now().UTC()
	ev := businessDecisionEvidence{
		WireVersion:              1,
		ProviderID:               "provider",
		PepClientID:              "pep",
		PepPolicyRevision:        7,
		CatalogGeneration:        1,
		CatalogDigest:            "sha256:" + strings.Repeat("a", 64),
		CapabilityID:             "cap",
		CapabilityVersion:        1,
		ContractDigest:           "sha256:" + strings.Repeat("b", 64),
		FullMethod:               "/fixture.Service/Get",
		DescriptorDigest:         "sha256:" + strings.Repeat("c", 64),
		RPCKind:                  "unary",
		ResourceType:             "object",
		ResourceID:               "fixed",
		MessageDigest:            "sha256:" + strings.Repeat("d", 64),
		MessageLength:            64,
		ForwardedMetadataDigest:  "sha256:" + strings.Repeat("e", 64),
		ProviderCredentialDigest: "sha256:" + strings.Repeat("f", 64),
		RequestBinding:           "binding-token-12345678901234",
	}
	receiptObj := map[string]any{
		"wireVersion":              ev.WireVersion,
		"providerId":               ev.ProviderID,
		"pepClientId":              ev.PepClientID,
		"pepPolicyRevision":        ev.PepPolicyRevision,
		"catalogGeneration":        ev.CatalogGeneration,
		"catalogDigest":            ev.CatalogDigest,
		"capabilityId":             ev.CapabilityID,
		"capabilityVersion":        ev.CapabilityVersion,
		"contractDigest":           ev.ContractDigest,
		"fullMethod":               ev.FullMethod,
		"descriptorDigest":         ev.DescriptorDigest,
		"rpcKind":                  ev.RPCKind,
		"resourceType":             ev.ResourceType,
		"resourceId":               ev.ResourceID,
		"messageDigest":            ev.MessageDigest,
		"messageLength":            ev.MessageLength,
		"forwardedMetadataDigest":  ev.ForwardedMetadataDigest,
		"providerCredentialDigest": ev.ProviderCredentialDigest,
		"providerCredential":       map[string]any{"subject": "verified-user", "audience": "verified-audience"},
		"requestBinding":           ev.RequestBinding,
		"allowed":                  true,
		"reason":                   "rbac",
		"actionId":                 "read",
		"organizationId":           "org-1",
		"principalDigest":          strings.Repeat("1", 64),
		"issuedAt":                 now.Add(-time.Second).Format(time.RFC3339Nano),
		"expiresAt":                now.Add(4 * time.Second).Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(receiptObj)
	if err != nil {
		b.Fatal(err)
	}
	catExp := now.Add(30 * time.Second)

	b.Run("fast_path", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _, ok, handled := verifyBusinessReceiptFast(raw, ev, "read", "org-1", catExp, now)
			if !ok || !handled {
				b.Fatalf("fast verify failed: ok=%v handled=%v", ok, handled)
			}
		}
	})
	b.Run("typed_entry", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _, ok := verifyBusinessReceiptTyped(raw, ev, "read", "org-1", catExp, now)
			if !ok {
				b.Fatal("typed verify failed")
			}
		}
	})
}

func BenchmarkCatalogAndCapabilityDigest(b *testing.B) {
	action := "item.read"
	cap := capability{
		CapabilityID: "item.read",
		Version:      1,
		Enabled:      true,
		AccessMode:   "authorized",
		Method:       http.MethodGet,
		PathTemplate: "/items/{id}",
		ActionID:     &action,
		Resource:     &resource{Type: "item", ID: extractor{Kind: "pathSegment", Name: "id", Format: "asciiToken"}},
		Query:        queryPolicy{Mode: "none"},
		Request:      requestPolicy{Body: "none", MaxBytes: 0},
		Response:     responsePolicy{MaxBytes: 4096, Redirects: "deny"},
	}
	cap.ContractDigest = capabilityDigest(cap)
	cat := &catalog{
		SchemaVersion: 1,
		ProviderID:    "prov-1",
		Generation:    1,
		Capabilities:  []capability{cap},
	}

	b.Run("capabilityDigest", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = capabilityDigest(cap)
		}
	})
	b.Run("catalogDigest", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = catalogDigest(cat)
		}
	})
}

func BenchmarkDecodeStreamCheckFast(b *testing.B) {
	raw := []byte(`{"results":[{"allowed":true,"reason":"role_binding"}],"pepPolicyRevision":7}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		allowed, hasReason, rev, ok, handled := decodeStreamCheckFast(raw)
		if !allowed || !hasReason || rev != 7 || !ok || !handled {
			b.Fatal("decodeStreamCheckFast failed")
		}
	}
}

func BenchmarkApplyRecordScope(b *testing.B) {
	policy := testScopePolicy()
	scope := &recordScope{
		IDs: []string{"proj-1", "proj-2", "proj-3", "proj-4"},
	}
	rawQuery := "page=1&filter=name+%3D+%22open%22&sort=-name"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := applyRecordScope(rawQuery, policy, scope); err != nil {
			b.Fatal(err)
		}
	}
}

// --- End-to-End HTTP PEP Proxy Benchmarks ---

func newBenchHTTPProxy(b *testing.B, allowDecision bool, withSink bool) (*Proxy, func()) {
	b.Helper()

	sinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))

	grantAndUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/http-capabilities/decide" {
			var in map[string]any
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			actionID := "item.read"
			if in["method"] == http.MethodPost {
				actionID = "item.write"
			}
			out := map[string]any{
				"allowed":                  allowDecision,
				"reason":                   "rbac",
				"providerId":               in["providerId"],
				"pepClientId":              in["pepClientId"],
				"catalogGeneration":        in["catalogGeneration"],
				"catalogDigest":            in["catalogDigest"],
				"capabilityId":             in["capabilityId"],
				"capabilityVersion":        in["capabilityVersion"],
				"contractDigest":           in["contractDigest"],
				"actionId":                 actionID,
				"resourceType":             "item",
				"resourceId":               in["resourceId"],
				"method":                   in["method"],
				"canonicalPath":            in["canonicalPath"],
				"canonicalQueryDigest":     in["canonicalQueryDigest"],
				"forwardedHeaderDigest":    in["forwardedHeaderDigest"],
				"bodyDigest":               in["bodyDigest"],
				"bodyLength":               in["bodyLength"],
				"providerCredentialDigest": in["providerCredentialDigest"],
				"providerSubject":          "bench-user",
				"providerAudience":         "bench-aud",
				"requestBinding":           in["requestBinding"],
				"principalDigest":          strings.Repeat("a", 64),
				"issuedAt":                 now.Format(time.RFC3339Nano),
				"expiresAt":                now.Add(5 * time.Second).Format(time.RFC3339Nano),
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	readAction := "item.read"
	writeAction := "item.write"
	getCap := capability{
		CapabilityID: "item.read", Version: 1, Enabled: true, AccessMode: "authorized",
		Method: http.MethodGet, PathTemplate: "/items/{id}", ActionID: &readAction,
		Resource: &resource{Type: "item", ID: extractor{Kind: "pathSegment", Name: "id", Format: "asciiToken"}},
		Query:    queryPolicy{Mode: "none"}, Request: requestPolicy{Body: "none", MaxBytes: 0},
		Response: responsePolicy{MaxBytes: 4096, Redirects: "deny"},
	}
	getCap.ContractDigest = capabilityDigest(getCap)
	postCap := capability{
		CapabilityID: "item.write", Version: 1, Enabled: true, AccessMode: "authorized",
		Method: http.MethodPost, PathTemplate: "/items/{id}", ActionID: &writeAction,
		Resource: &resource{Type: "item", ID: extractor{Kind: "pathSegment", Name: "id", Format: "asciiToken"}},
		Query:    queryPolicy{Mode: "none"}, Request: requestPolicy{Body: "json", MaxBytes: 4096},
		Response: responsePolicy{MaxBytes: 4096, Redirects: "deny"},
	}
	postCap.ContractDigest = capabilityDigest(postCap)
	pubCap := capability{
		CapabilityID: "auth.login", Version: 1, Enabled: true, AccessMode: "public_authn",
		Method: http.MethodPost, PathTemplate: "/auth/login",
		Query:    queryPolicy{Mode: "none"}, Request: requestPolicy{Body: "json", MaxBytes: 4096},
		Response: responsePolicy{MaxBytes: 4096, Redirects: "deny"},
	}
	pubCap.ContractDigest = capabilityDigest(pubCap)

	cat := &catalog{
		SchemaVersion: 1, ProviderID: "prov-1", PepClientID: "pep-1", Generation: 1,
		Capabilities: []capability{getCap, postCap, pubCap},
		IssuedAt:     time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:    time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		expiresAt:    time.Now().UTC().Add(time.Hour),
	}
	cat.expiresAtRaw = cat.ExpiresAt
	cat.CatalogDigest = catalogDigest(cat)

	p, err := New(config.ProxyConfig{
		AuthorizationMode:         "forward-user",
		Enabled:                   true,
		ProviderID:                "prov-1",
		PepClientID:               "pep-1",
		Origin:                    grantAndUpstream.URL,
		ExpectedCatalogDigest:     cat.CatalogDigest,
		AppAuthKey:                "app-key",
		AuthnLimiterKey:           "limiter-key",
		MaxRequestBytes:           4096,
		MaxResponseBytes:          4096,
		PublicAuthnGlobalCapacity: 4096,
		PublicAuthnPeerCapacity:   4096,
		PublicAuthnGlobalRefill:   time.Millisecond,
		PublicAuthnPeerRefill:     time.Millisecond,
	}, grantAndUpstream.URL, grantAndUpstream.Client(), 128)
	if err != nil {
		b.Fatal(err)
	}
	p.active = cat

	var evSink *sink.Sink
	if withSink {
		evSink = sink.New(config.SinkConfig{
			URL:           sinkSrv.URL + "/events",
			Kind:          "audit",
			Methods:       []string{"POST", "PUT", "PATCH", "DELETE"},
			IncludeDenies: true,
			BufferSize:    16384,
			BatchSize:     256,
			FlushInterval: 20 * time.Millisecond,
			Timeout:       2 * time.Second,
		}, nil)
		p.SetSink(evSink)
	}

	cleanup := func() {
		if evSink != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = evSink.Close(ctx)
		}
		grantAndUpstream.Close()
		sinkSrv.Close()
	}
	return p, cleanup
}

func BenchmarkHTTPProxyGET(b *testing.B) {
	for _, withSink := range []bool{false, true} {
		name := "sink_off"
		if withSink {
			name = "sink_on"
		}
		b.Run(name, func(b *testing.B) {
			p, cleanup := newBenchHTTPProxy(b, true, withSink)
			defer cleanup()
			h := p.Handler()

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				req := httptest.NewRequest(http.MethodGet, "/items/item-1", nil)
				req.Header.Set("Authorization", "Bearer bench-jwt-token")
				req.Header.Set("X-Organization-ID", "org-1")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != http.StatusOK {
					b.Fatalf("status=%d body=%s", w.Code, w.Body.String())
				}
			}
		})
	}
}

func BenchmarkHTTPProxyPOSTJSON(b *testing.B) {
	body := []byte(`{"name":"benchmark-item","count":42}`)
	for _, withSink := range []bool{false, true} {
		name := "sink_off"
		if withSink {
			name = "sink_on"
		}
		b.Run(name, func(b *testing.B) {
			p, cleanup := newBenchHTTPProxy(b, true, withSink)
			defer cleanup()
			h := p.Handler()

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				req := httptest.NewRequest(http.MethodPost, "/items/item-1", bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer bench-jwt-token")
				req.Header.Set("X-Organization-ID", "org-1")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != http.StatusOK {
					b.Fatalf("status=%d body=%s", w.Code, w.Body.String())
				}
			}
		})
	}
}

func BenchmarkHTTPProxyAuthzDenied(b *testing.B) {
	for _, tc := range []struct {
		name     string
		withAuth bool
		withSink bool
		wantCode int
	}{
		{"401_missing_auth_sink_off", false, false, http.StatusUnauthorized},
		{"401_missing_auth_sink_on", false, true, http.StatusUnauthorized},
		{"403_grant_deny_sink_off", true, false, http.StatusForbidden},
		{"403_grant_deny_sink_on", true, true, http.StatusForbidden},
	} {
		b.Run(tc.name, func(b *testing.B) {
			p, cleanup := newBenchHTTPProxy(b, false, tc.withSink)
			defer cleanup()
			h := p.Handler()

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				req := httptest.NewRequest(http.MethodGet, "/items/item-1", nil)
				if tc.withAuth {
					req.Header.Set("Authorization", "Bearer bench-jwt-token")
				}
				req.Header.Set("X-Organization-ID", "org-1")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != tc.wantCode {
					b.Fatalf("status=%d, want %d", w.Code, tc.wantCode)
				}
			}
		})
	}
}

type benchHTTPGRPCPDP struct {
	pdppb.UnimplementedPolicyDecisionPointServer
}

func (p *benchHTTPGRPCPDP) DecideHttp(_ context.Context, in *pdppb.DecisionRequest) (*pdppb.DecisionResponse, error) {
	var fields map[string]any
	if err := json.Unmarshal(in.EvidenceJson, &fields); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	out := map[string]any{
		"allowed":                  true,
		"reason":                   "rbac",
		"providerId":               fields["providerId"],
		"pepClientId":              fields["pepClientId"],
		"catalogGeneration":        fields["catalogGeneration"],
		"catalogDigest":            fields["catalogDigest"],
		"capabilityId":             fields["capabilityId"],
		"capabilityVersion":        fields["capabilityVersion"],
		"contractDigest":           fields["contractDigest"],
		"actionId":                 "item.read",
		"resourceType":             "item",
		"resourceId":               fields["resourceId"],
		"method":                   fields["method"],
		"canonicalPath":            fields["canonicalPath"],
		"canonicalQueryDigest":     fields["canonicalQueryDigest"],
		"forwardedHeaderDigest":    fields["forwardedHeaderDigest"],
		"bodyDigest":               fields["bodyDigest"],
		"bodyLength":               fields["bodyLength"],
		"providerCredentialDigest": fields["providerCredentialDigest"],
		"providerSubject":          "bench-user",
		"providerAudience":         "bench-aud",
		"requestBinding":           fields["requestBinding"],
		"principalDigest":          strings.Repeat("a", 64),
		"issuedAt":                 now.Format(time.RFC3339Nano),
		"expiresAt":                now.Add(5 * time.Second).Format(time.RFC3339Nano),
	}
	b, err := json.Marshal(out)
	return &pdppb.DecisionResponse{DecisionJson: b}, err
}

func BenchmarkHTTPProxyWithGRPCLearner(b *testing.B) {
	pdpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	pdp := grpc.NewServer()
	pdppb.RegisterPolicyDecisionPointServer(pdp, &benchHTTPGRPCPDP{})
	go pdp.Serve(pdpListener)
	defer func() { pdp.Stop(); pdpListener.Close() }()

	p, cleanup := newBenchHTTPProxy(b, true, false)
	defer cleanup()
	if err := p.ConfigureGRPCLearner(pdpListener.Addr().String(), "", "", 2*time.Second); err != nil {
		b.Fatal(err)
	}
	defer p.CloseGRPCLearner()
	h := p.Handler()

	b.Run("sequential", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			req := httptest.NewRequest(http.MethodGet, "/items/item-1", nil)
			req.Header.Set("Authorization", "Bearer bench-jwt-token")
			req.Header.Set("X-Organization-ID", "org-1")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				b.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		}
	})
	b.Run("parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				req := httptest.NewRequest(http.MethodGet, "/items/item-1", nil)
				req.Header.Set("Authorization", "Bearer bench-jwt-token")
				req.Header.Set("X-Organization-ID", "org-1")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != http.StatusOK {
					b.Errorf("status=%d body=%s", w.Code, w.Body.String())
					return
				}
			}
		})
	})
}

// --- End-to-End gRPC Unary PEP Proxy Benchmarks ---

type benchUnaryPDP struct {
	pdppb.UnimplementedPolicyDecisionPointServer
	cat   businessCatalog
	allow bool
}

func (p *benchUnaryPDP) GetGrpcCatalog(context.Context, *pdppb.CatalogRequest) (*pdppb.CatalogResponse, error) {
	now := time.Now().UTC()
	cat := p.cat
	cat.IssuedAt = now.Format(time.RFC3339Nano)
	cat.ExpiresAt = now.Add(25 * time.Second).Format(time.RFC3339Nano)
	b, err := json.Marshal(cat)
	if err != nil {
		return nil, err
	}
	return &pdppb.CatalogResponse{CatalogJson: b}, nil
}

func (p *benchUnaryPDP) DecideGrpc(_ context.Context, in *pdppb.DecisionRequest) (*pdppb.DecisionResponse, error) {
	var fields map[string]any
	if err := json.Unmarshal(in.EvidenceJson, &fields); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	fields["providerCredential"] = map[string]any{"subject": "bench-user", "audience": "bench-aud"}
	fields["allowed"] = p.allow
	fields["reason"] = "rbac"
	fields["actionId"] = "read"
	fields["organizationId"] = "org"
	fields["principalDigest"] = strings.Repeat("1", 64)
	fields["issuedAt"] = now.Format(time.RFC3339Nano)
	fields["expiresAt"] = now.Add(4 * time.Second).Format(time.RFC3339Nano)
	out, err := json.Marshal(fields)
	return &pdppb.DecisionResponse{DecisionJson: out}, err
}

func newBenchUnaryProxy(b *testing.B, allow, withSink bool) (*grpc.ClientConn, func()) {
	b.Helper()

	sinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))

	desc := &descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{{
		Name: proto.String("fixture.proto"), Package: proto.String("fixture"), Syntax: proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{Name: proto.String("Request")}, {Name: proto.String("Response")}},
		Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("Service"), Method: []*descriptorpb.MethodDescriptorProto{{
			Name: proto.String("Get"), InputType: proto.String(".fixture.Request"), OutputType: proto.String(".fixture.Response"),
		}}}},
	}}}
	descBytes, err := proto.Marshal(desc)
	if err != nil {
		b.Fatal(err)
	}
	cap := businessCapability{
		CapabilityID: "cap", Version: 1, Enabled: true, FullMethod: "/fixture.Service/Get",
		DescriptorDigest: shaBytes(descBytes), ActionID: "read", ResourceType: "object", ResourceID: "fixed",
		MaxMessageBytes: 128 << 10,
	}
	cap.ContractDigest, _ = businessCapabilityDigest(cap)
	now := time.Now().UTC()
	cat := businessCatalog{
		SchemaVersion: 1, ProviderID: "provider", Generation: 1, Capabilities: []businessCapability{cap},
		PepClientID: "pep", AuthorizationMode: "user", PepPolicyRevision: 7,
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(25 * time.Second).Format(time.RFC3339Nano),
	}
	cat.CatalogDigest, _ = businessCatalogDigest(cat)

	pdpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	pdp := grpc.NewServer()
	pdppb.RegisterPolicyDecisionPointServer(pdp, &benchUnaryPDP{cat: cat, allow: allow})
	go pdp.Serve(pdpListener)

	upstreamListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	upstream := grpc.NewServer(grpc.ForceServerCodec(rawRPCCodec{}), grpc.UnknownServiceHandler(func(_ any, s grpc.ServerStream) error {
		var req []byte
		if err := s.RecvMsg(&req); err != nil {
			return err
		}
		return s.SendMsg(&req)
	}))
	go upstream.Serve(upstreamListener)

	p := &Proxy{cfg: config.ProxyConfig{ProviderID: "provider", PepClientID: "pep", AppAuthKey: "test"}}
	if err := p.ConfigureGRPCLearner(pdpListener.Addr().String(), "", "", 2*time.Second); err != nil {
		b.Fatal(err)
	}

	var evSink *sink.Sink
	if withSink {
		evSink = sink.New(config.SinkConfig{
			URL:           sinkSrv.URL + "/events",
			Kind:          "audit",
			Methods:       []string{"POST"},
			IncludeDenies: true,
			BufferSize:    16384,
			BatchSize:     256,
			FlushInterval: 20 * time.Millisecond,
			Timeout:       2 * time.Second,
		}, nil)
		p.SetSink(evSink)
	}

	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	file := businessFile{
		Listen:          reserved.Addr().String(),
		Upstream:        upstreamListener.Addr().String(),
		CatalogDigest:   cat.CatalogDigest,
		MaxMessageBytes: 128 << 10,
		Methods:         []businessFileMethod{{Capability: cap, Descriptor: descBytes}},
	}
	cfgBytes, _ := json.Marshal(file)
	cfgPath := filepath.Join(b.TempDir(), "business.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		b.Fatal(err)
	}
	srv, err := p.newBusinessServer(cfgPath, reserved)
	if err != nil {
		b.Fatal(err)
	}
	go srv.Serve()

	conn, err := grpc.NewClient("passthrough:///"+srv.listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry(), grpc.WithDisableServiceConfig())
	if err != nil {
		b.Fatal(err)
	}

	cleanup := func() {
		_ = conn.Close()
		srv.Close()
		if evSink != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = evSink.Close(ctx)
		}
		p.CloseGRPCLearner()
		upstream.Stop()
		_ = upstreamListener.Close()
		pdp.Stop()
		_ = pdpListener.Close()
		sinkSrv.Close()
	}
	return conn, cleanup
}

func BenchmarkGRPCUnaryProxy(b *testing.B) {
	for _, tc := range []struct {
		name     string
		size     int
		withSink bool
		parallel bool
	}{
		{"64B_sink_off_seq", 64, false, false},
		{"64B_sink_on_seq", 64, true, false},
		{"64B_sink_off_par", 64, false, true},
		{"4KB_sink_off_seq", 4096, false, false},
		{"64KB_sink_off_seq", 65536, false, false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			conn, cleanup := newBenchUnaryProxy(b, true, tc.withSink)
			defer cleanup()

			payload := bytes.Repeat([]byte("x"), tc.size)
			md := metadata.Pairs("authorization", "Bearer bench-jwt-token", "x-organization-id", "org")

			b.SetBytes(int64(tc.size))
			b.ReportAllocs()
			b.ResetTimer()
			if tc.parallel {
				b.RunParallel(func(pb *testing.PB) {
					var resp []byte
					for pb.Next() {
						ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), md), time.Second)
						err := conn.Invoke(ctx, "/fixture.Service/Get", &payload, &resp, grpc.ForceCodec(rawRPCCodec{}))
						cancel()
						if err != nil {
							b.Error(err)
							return
						}
					}
				})
			} else {
				var resp []byte
				for i := 0; i < b.N; i++ {
					ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), md), time.Second)
					err := conn.Invoke(ctx, "/fixture.Service/Get", &payload, &resp, grpc.ForceCodec(rawRPCCodec{}))
					cancel()
					if err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

func BenchmarkGRPCUnaryProxyDenied(b *testing.B) {
	conn, cleanup := newBenchUnaryProxy(b, false, true)
	defer cleanup()

	payload := []byte("deny-payload")
	md := metadata.Pairs("authorization", "Bearer bench-jwt-token", "x-organization-id", "org")
	var resp []byte

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), md), time.Second)
		err := conn.Invoke(ctx, "/fixture.Service/Get", &payload, &resp, grpc.ForceCodec(rawRPCCodec{}))
		cancel()
		if err == nil {
			b.Fatal("expected PermissionDenied")
		}
	}
}

// --- End-to-End gRPC Server-Streaming Relay Benchmark ---

type benchStreamPDP struct {
	pdppb.UnimplementedPolicyDecisionPointServer
}

func (p *benchStreamPDP) BatchCheckProviderUser(context.Context, *pdppb.ProviderUserBatchRequest) (*pdppb.DecisionResponse, error) {
	return &pdppb.DecisionResponse{DecisionJson: []byte(`{"results":[{"allowed":true,"reason":"rbac"}],"pepPolicyRevision":7}`)}, nil
}

func BenchmarkGRPCStreamRelay(b *testing.B) {
	desc := &descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{{
		Name: proto.String("stream.proto"), Package: proto.String("fixture"), Syntax: proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{Name: proto.String("Request")}, {Name: proto.String("Chunk")}},
		Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("Stream"), Method: []*descriptorpb.MethodDescriptorProto{{
			Name: proto.String("Watch"), InputType: proto.String(".fixture.Request"), OutputType: proto.String(".fixture.Chunk"), ServerStreaming: proto.Bool(true),
		}}}},
	}}}
	descBytes, err := proto.Marshal(desc)
	if err != nil {
		b.Fatal(err)
	}

	pdpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	pdp := grpc.NewServer()
	pdppb.RegisterPolicyDecisionPointServer(pdp, &benchStreamPDP{})
	go pdp.Serve(pdpListener)
	defer func() { pdp.Stop(); pdpListener.Close() }()

	for _, frameCount := range []int{1, 5} {
		b.Run(fmt.Sprintf("frames_%d", frameCount), func(b *testing.B) {
			chunk := bytes.Repeat([]byte("f"), 1024)
			upstreamListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			upstream := grpc.NewServer(grpc.ForceServerCodec(rawRPCCodec{}), grpc.UnknownServiceHandler(func(_ any, s grpc.ServerStream) error {
				var req []byte
				if err := s.RecvMsg(&req); err != nil {
					return err
				}
				for i := 0; i < frameCount; i++ {
					if err := s.SendMsg(&chunk); err != nil {
						return err
					}
				}
				return nil
			}))
			go upstream.Serve(upstreamListener)
			defer func() { upstream.Stop(); _ = upstreamListener.Close() }()

			p := &Proxy{cfg: config.ProxyConfig{ProviderID: "provider", PepClientID: "pep", AppAuthKey: "test"}}
			if err := p.ConfigureGRPCLearner(pdpListener.Addr().String(), "", "", 2*time.Second); err != nil {
				b.Fatal(err)
			}
			defer p.CloseGRPCLearner()

			pilot, err := newStreamPilot(p, upstreamListener.Addr().String(), "/fixture.Stream/Watch", descBytes, shaBytes(descBytes), "provider", "org", "read", "page", "x-page", []string{"x-page", "x-site"}, map[string]string{"x-site": "main"}, 64<<10, 16)
			if err != nil {
				b.Fatal(err)
			}
			srv := pilot.server()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			go srv.Serve(ln)
			defer func() { srv.Stop(); _ = ln.Close(); _ = pilot.upstream.Close() }()

			conn, err := grpc.NewClient("passthrough:///"+ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry(), grpc.WithDisableServiceConfig())
			if err != nil {
				b.Fatal(err)
			}
			defer conn.Close()

			md := metadata.Pairs("authorization", "Bearer bench-jwt-token", "x-organization-id", "org", "x-page", "page1", "x-site", "main")
			reqMsg := []byte("open")

			b.SetBytes(int64(frameCount * len(chunk)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), md), 2*time.Second)
				st, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, "/fixture.Stream/Watch", grpc.ForceCodec(rawRPCCodec{}))
				if err != nil {
					cancel()
					b.Fatal(err)
				}
				if err := st.SendMsg(&reqMsg); err != nil {
					cancel()
					b.Fatal(err)
				}
				if err := st.CloseSend(); err != nil {
					cancel()
					b.Fatal(err)
				}
				var recv []byte
				got := 0
				for {
					err := st.RecvMsg(&recv)
					if err == io.EOF {
						break
					}
					if err != nil {
						cancel()
						b.Fatal(err)
					}
					got++
				}
				cancel()
				if got != frameCount {
					b.Fatalf("got %d frames, want %d", got, frameCount)
				}
			}
		})
	}
}
