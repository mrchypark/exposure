package capability

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

func TestHTTPProxySinkIntegrationAndSecurityGuardrails(t *testing.T) {
	var (
		mu         sync.Mutex
		rawPayloads []string
		gotEvents  []sink.Event
	)
	sinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var payload struct {
			Events []sink.Event `json:"events"`
		}
		if err := json.Unmarshal(b, &payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		rawPayloads = append(rawPayloads, string(b))
		gotEvents = append(gotEvents, payload.Events...)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer sinkSrv.Close()

	var allowDecision atomic.Bool
	allowDecision.Store(true)
	var upstreamStatus atomic.Int32
	upstreamStatus.Store(http.StatusCreated)
	grantAndUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/http-capabilities/decide" {
			var in map[string]any
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			actionID := "item.write"
			if in["method"] == http.MethodGet {
				actionID = "item.read"
			}
			out := map[string]any{
				"allowed":                  allowDecision.Load(),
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
				"providerSubject":          "verified-user",
				"providerAudience":         "verified-audience",
				"requestBinding":           in["requestBinding"],
				"principalDigest":          strings.Repeat("a", 64),
				"issuedAt":                 now.Format(time.RFC3339Nano),
				"expiresAt":                now.Add(5 * time.Second).Format(time.RFC3339Nano),
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(int(upstreamStatus.Load()))
		_, _ = w.Write([]byte(`{"response_secret":"super-secret-response-body"}`))
	}))
	defer grantAndUpstream.Close()

	writeAction := "item.write"
	readAction := "item.read"
	postCap := capability{
		CapabilityID: "item.write",
		Version:      1,
		Enabled:      true,
		AccessMode:   "authorized",
		Method:       http.MethodPost,
		PathTemplate: "/workspaces/{workspaceId}/items/{id}",
		ActionID:     &writeAction,
		Resource:     &resource{Type: "item", ID: extractor{Kind: "pathSegment", Name: "id", Format: "asciiToken"}},
		Query:        queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "q", Format: "asciiToken"}}},
		Request:      requestPolicy{Body: "json", MaxBytes: 1024},
		Response:     responsePolicy{MaxBytes: 1024, Redirects: "deny", ErrorStatuses: []int{http.StatusForbidden}},
	}
	postCap.ContractDigest = capabilityDigest(postCap)
	getCap := capability{
		CapabilityID: "item.read",
		Version:      1,
		Enabled:      true,
		AccessMode:   "authorized",
		Method:       http.MethodGet,
		PathTemplate: "/workspaces/{workspaceId}/items/{id}",
		ActionID:     &readAction,
		Resource:     &resource{Type: "item", ID: extractor{Kind: "pathSegment", Name: "id", Format: "asciiToken"}},
		Query:        queryPolicy{Mode: "none"},
		Request:      requestPolicy{Body: "none", MaxBytes: 0},
		Response:     responsePolicy{MaxBytes: 1024, Redirects: "deny"},
	}
	getCap.ContractDigest = capabilityDigest(getCap)

	cat := &catalog{
		SchemaVersion: 1,
		ProviderID:    "prov-1",
		PepClientID:   "pep-1",
		Generation:    1,
		Capabilities:  []capability{postCap, getCap},
		IssuedAt:      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:     time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
		expiresAt:     time.Now().UTC().Add(time.Minute),
	}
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
		PublicAuthnGlobalCapacity: 64,
		PublicAuthnPeerCapacity:   8,
		PublicAuthnGlobalRefill:   time.Second,
		PublicAuthnPeerRefill:     time.Second,
	}, grantAndUpstream.URL, grantAndUpstream.Client(), 8)
	if err != nil {
		t.Fatal(err)
	}
	p.active = cat

	evSink := sink.New(config.SinkConfig{
		URL:           sinkSrv.URL + "/api/v1/internal/events",
		Kind:          "audit",
		Methods:       []string{"POST", "PUT", "PATCH", "DELETE"},
		IncludeDenies: true,
		BufferSize:    32,
		BatchSize:     8,
		FlushInterval: time.Minute,
		Timeout:       2 * time.Second,
	}, nil)
	p.SetSink(evSink)

	// 1. POST allowed -> emitted (must not leak body, token, or query value)
	req1 := httptest.NewRequest(http.MethodPost, "/workspaces/ws-9/items/i-1?q=secret-query-val", bytes.NewBufferString(`{"body_secret":"super-secret-body"}`))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("Authorization", "Bearer super-secret-jwt-token")
	req1.Header.Set("X-Organization-ID", "org-1")
	req1.Header.Set("X-Attempt-ID", "att-1")
	req1.Header.Set("X-Causation-Event-ID", "ce-2")
	w1 := httptest.NewRecorder()
	p.Handler().ServeHTTP(w1, req1)
	if w1.Code != http.StatusCreated {
		t.Fatalf("POST status=%d body=%s", w1.Code, w1.Body.String())
	}

	// 2. GET allowed -> NOT emitted with default write-only methods
	req2 := httptest.NewRequest(http.MethodGet, "/workspaces/ws-9/items/i-1", nil)
	req2.Header.Set("Authorization", "Bearer super-secret-jwt-token")
	req2.Header.Set("X-Organization-ID", "org-1")
	w2 := httptest.NewRecorder()
	p.Handler().ServeHTTP(w2, req2)
	if w2.Code != http.StatusCreated {
		t.Fatalf("GET allow status=%d", w2.Code)
	}

	// 3. GET denied (403) -> emitted with Grant-verified actor and org_id
	allowDecision.Store(false)
	req3 := httptest.NewRequest(http.MethodGet, "/workspaces/ws-9/items/i-1", nil)
	req3.Header.Set("Authorization", "Bearer super-secret-jwt-token")
	req3.Header.Set("X-Organization-ID", "org-1")
	w3 := httptest.NewRecorder()
	p.Handler().ServeHTTP(w3, req3)
	if w3.Code != http.StatusForbidden {
		t.Fatalf("GET deny status=%d", w3.Code)
	}

	// 4. GET missing auth (401) -> emitted with empty actor and empty unverified org_id
	req4 := httptest.NewRequest(http.MethodGet, "/workspaces/ws-9/items/i-1", nil)
	req4.Header.Set("X-Organization-ID", "spoofed-org")
	w4 := httptest.NewRecorder()
	p.Handler().ServeHTTP(w4, req4)
	if w4.Code != http.StatusUnauthorized {
		t.Fatalf("GET unauth status=%d", w4.Code)
	}

	// 5. POST allowed by Grant, but upstream returns allowlisted 403 -> NOT misclassified as exposure.authz.denied
	allowDecision.Store(true)
	upstreamStatus.Store(http.StatusForbidden)
	req5 := httptest.NewRequest(http.MethodPost, "/workspaces/ws-9/items/i-1?q=secret-query-val", bytes.NewBufferString(`{"body_secret":"super-secret-body"}`))
	req5.Header.Set("Content-Type", "application/json")
	req5.Header.Set("Authorization", "Bearer super-secret-jwt-token")
	req5.Header.Set("X-Organization-ID", "org-1")
	w5 := httptest.NewRecorder()
	p.Handler().ServeHTTP(w5, req5)
	if w5.Code != http.StatusForbidden {
		t.Fatalf("POST upstream-403 status=%d", w5.Code)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := evSink.Close(ctx); err != nil {
		t.Fatalf("sink Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotEvents) != 4 {
		t.Fatalf("got %d events, want 4: %+v", len(gotEvents), gotEvents)
	}

	// Check event 1: POST committed
	e0 := gotEvents[0]
	if e0.EventType != "exposure.request.completed" || e0.Phase != "committed" || e0.Outcome != "committed" || e0.Actor != "verified-user" || e0.OrgID != "org-1" || e0.WorkspaceID != "ws-9" || e0.Action != "item.write" || e0.OperationID != "att-1" || e0.Causation == nil || e0.Causation.CausationEventID != "ce-2" || e0.SourceRef == nil || e0.SourceRef.ResourceID != "i-1" || e0.Summary.PathTemplate != "/workspaces/{workspaceId}/items/{id}" || e0.Summary.StatusCode != http.StatusCreated {
		t.Fatalf("unexpected POST event: %+v", e0)
	}

	// Check event 2: GET 403 denied
	e1 := gotEvents[1]
	if e1.EventType != "exposure.authz.denied" || e1.Phase != "rejected" || e1.Outcome != "denied" || e1.Actor != "verified-user" || e1.OrgID != "org-1" || e1.Summary.StatusCode != http.StatusForbidden {
		t.Fatalf("unexpected 403 event: %+v", e1)
	}

	// Check event 3: GET 401 denied (must NOT trust spoofed unverified X-Organization-ID)
	e2 := gotEvents[2]
	if e2.EventType != "exposure.authz.denied" || e2.Phase != "rejected" || e2.Outcome != "denied" || e2.Actor != "" || e2.OrgID != "" || e2.Summary.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unexpected 401 event: %+v", e2)
	}

	// Check event 4: POST allowed by Grant, upstream 403 -> completed/failed (not authz.denied)
	e3 := gotEvents[3]
	if e3.EventType != "exposure.request.completed" || e3.Phase != "attempted" || e3.Outcome != "failed" || e3.Summary.StatusCode != http.StatusForbidden {
		t.Fatalf("unexpected upstream-403 event: %+v", e3)
	}

	// Security guardrails: no secrets/bodies/query values anywhere in sink payloads
	joined := strings.Join(rawPayloads, "\n")
	for _, forbidden := range []string{"super-secret-body", "super-secret-response-body", "super-secret-jwt-token", "secret-query-val"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("sink payload leaked forbidden secret %q: %s", forbidden, joined)
		}
	}
}

func TestGRPCUnarySinkIntegration(t *testing.T) {
	var (
		mu          sync.Mutex
		rawPayloads []string
		gotEvents   []sink.Event
	)
	sinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var payload struct {
			Events []sink.Event `json:"events"`
		}
		if err := json.Unmarshal(b, &payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		rawPayloads = append(rawPayloads, string(b))
		gotEvents = append(gotEvents, payload.Events...)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer sinkSrv.Close()

	desc := &descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{{Name: proto.String("fixture.proto"), Package: proto.String("fixture"), Syntax: proto.String("proto3"), MessageType: []*descriptorpb.DescriptorProto{{Name: proto.String("Request")}, {Name: proto.String("Response")}}, Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("Service"), Method: []*descriptorpb.MethodDescriptorProto{{Name: proto.String("Get"), InputType: proto.String(".fixture.Request"), OutputType: proto.String(".fixture.Response")}}}}}}}
	descBytes, err := proto.Marshal(desc)
	if err != nil {
		t.Fatal(err)
	}
	cap := businessCapability{CapabilityID: "cap", Version: 1, Enabled: true, FullMethod: "/fixture.Service/Get", DescriptorDigest: shaBytes(descBytes), ActionID: "read", ResourceType: "object", ResourceID: "fixed", MaxMessageBytes: 1024}
	cap.ContractDigest, _ = businessCapabilityDigest(cap)
	now := time.Now().UTC()
	cat := businessCatalog{SchemaVersion: 1, ProviderID: "provider", Generation: 1, Capabilities: []businessCapability{cap}, PepClientID: "pep", AuthorizationMode: "user", PepPolicyRevision: 7, IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(25 * time.Second).Format(time.RFC3339Nano)}
	cat.CatalogDigest, _ = businessCatalogDigest(cat)
	catalogBytes, _ := json.Marshal(cat)

	secretBody := []byte("secret-grpc-body")
	authorization := "Bearer " + goauthyJWT(t, `{"iss":"https://issuer.example","sub":"user","aud":["client","audience"],"azp":"client"}`)
	preimage := append([]byte("grant.http-capability.provider-credential.v1"), make([]byte, 8)...)
	binary.BigEndian.PutUint64(preimage[len(preimage)-8:], uint64(len(authorization)))
	credentialHash := sha256.Sum256(append(preimage, []byte(authorization)...))
	expected := map[string]any{
		"wireVersion": float64(1), "providerId": "provider", "pepClientId": "pep", "pepPolicyRevision": float64(7),
		"catalogGeneration": float64(1), "catalogDigest": cat.CatalogDigest, "capabilityId": "cap", "capabilityVersion": float64(1),
		"contractDigest": cap.ContractDigest, "fullMethod": "/fixture.Service/Get", "descriptorDigest": cap.DescriptorDigest,
		"rpcKind": "unary", "resourceType": "object", "resourceId": "fixed",
		"messageDigest": shaBytes(secretBody), "messageLength": float64(len(secretBody)),
		"forwardedMetadataDigest":  "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"providerCredentialDigest": "sha256:" + hex.EncodeToString(credentialHash[:]),
	}

	pdpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pdp := grpc.NewServer()
	fixturePDP := &businessTestPDP{catalog: catalogBytes, mode: "allow", t: t, expected: expected, authorization: authorization}
	pdppb.RegisterPolicyDecisionPointServer(pdp, fixturePDP)
	go pdp.Serve(pdpListener)
	t.Cleanup(func() { pdp.Stop(); pdpListener.Close() })

	upstreamListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := grpc.NewServer(grpc.ForceServerCodec(rawRPCCodec{}), grpc.UnknownServiceHandler(func(_ any, s grpc.ServerStream) error {
		var b []byte
		if err := s.RecvMsg(&b); err != nil {
			return err
		}
		reply := []byte("secret-grpc-reply")
		return s.SendMsg(&reply)
	}))
	go upstream.Serve(upstreamListener)
	t.Cleanup(func() { upstream.Stop(); upstreamListener.Close() })

	p := &Proxy{cfg: config.ProxyConfig{ProviderID: "provider", PepClientID: "pep", AppAuthKey: "test"}}
	if err := p.ConfigureGRPCLearner(pdpListener.Addr().String(), "", "", 2*time.Second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.CloseGRPCLearner() })

	evSink := sink.New(config.SinkConfig{
		URL:           sinkSrv.URL,
		Kind:          "audit",
		Methods:       []string{"POST"},
		IncludeDenies: true,
		BufferSize:    16,
		BatchSize:     8,
		FlushInterval: time.Minute,
		Timeout:       2 * time.Second,
	}, nil)
	p.SetSink(evSink)

	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reserved.Close() })
	file := businessFile{
		Listen:          reserved.Addr().String(),
		Upstream:        upstreamListener.Addr().String(),
		CatalogDigest:   cat.CatalogDigest,
		MaxMessageBytes: 1024,
		Methods:         []businessFileMethod{{Capability: cap, Descriptor: descBytes}},
	}
	cfgBytes, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "business.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := p.newBusinessServer(cfgPath, reserved)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(srv.Close)

	conn, err := grpc.NewClient("passthrough:///"+srv.listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry(), grpc.WithDisableServiceConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	// 1. Allowed unary RPC
	ctx1, cancel1 := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", authorization, "x-organization-id", "org")), time.Second)
	defer cancel1()
	var resp []byte
	if err := conn.Invoke(ctx1, "/fixture.Service/Get", &secretBody, &resp, grpc.ForceCodec(rawRPCCodec{})); err != nil {
		t.Fatalf("allowed unary RPC failed: %v", err)
	}

	// 2. Denied unary RPC
	fixturePDP.mode = "deny"
	ctx2, cancel2 := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", authorization, "x-organization-id", "org")), time.Second)
	defer cancel2()
	if err := conn.Invoke(ctx2, "/fixture.Service/Get", &secretBody, &resp, grpc.ForceCodec(rawRPCCodec{})); err == nil {
		t.Fatal("expected denied unary RPC to fail")
	}

	// 3. Unauthenticated unary RPC (missing auth metadata) -> must include FullMethod and empty OrgID
	ctx3, cancel3 := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-organization-id", "spoofed-org")), time.Second)
	defer cancel3()
	if err := conn.Invoke(ctx3, "/fixture.Service/Get", &secretBody, &resp, grpc.ForceCodec(rawRPCCodec{})); err == nil {
		t.Fatal("expected unauthenticated unary RPC to fail")
	}

	closeCtx, cancelClose := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelClose()
	if err := evSink.Close(closeCtx); err != nil {
		t.Fatalf("sink Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotEvents) != 3 {
		t.Fatalf("got %d gRPC events, want 3: %+v", len(gotEvents), gotEvents)
	}
	if e := gotEvents[0]; e.EventType != "exposure.grpc.completed" || e.Phase != "committed" || e.Outcome != "committed" || e.Actor != "verified-user" || e.OrgID != "org" || e.Action != "read" || e.Summary.Protocol != "grpc" || e.Summary.FullMethod != "/fixture.Service/Get" || e.Summary.GRPCCode != "OK" {
		t.Fatalf("unexpected allowed gRPC event: %+v", e)
	}
	if e := gotEvents[1]; e.EventType != "exposure.grpc.authz.denied" || e.Phase != "rejected" || e.Outcome != "denied" || e.Actor != "verified-user" || e.OrgID != "org" || e.Summary.GRPCCode != "PermissionDenied" {
		t.Fatalf("unexpected denied gRPC event: %+v", e)
	}
	if e := gotEvents[2]; e.EventType != "exposure.grpc.authz.denied" || e.Phase != "rejected" || e.Outcome != "denied" || e.Actor != "" || e.OrgID != "" || e.Summary.FullMethod != "/fixture.Service/Get" || e.Summary.GRPCCode != "Unauthenticated" {
		t.Fatalf("unexpected unauthenticated gRPC event: %+v", e)
	}

	joined := strings.Join(rawPayloads, "\n")
	for _, forbidden := range []string{"secret-grpc-body", "secret-grpc-reply", authorization} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("gRPC sink payload leaked forbidden secret %q: %s", forbidden, joined)
		}
	}
}
