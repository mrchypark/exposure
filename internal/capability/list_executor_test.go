package capability

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
	"github.com/mrchypark/exposure/internal/pdppb"
	"github.com/mrchypark/exposure/pkg/pdpbackend"
	"google.golang.org/grpc"
)

type stubInProcessBackend struct {
	fresh       atomic.Bool
	snapshot    *pdpbackend.ScopeSnapshot
	recordScope *recordScope
	childAllow  map[string]bool
	batchCalls  atomic.Int64
}

func (b *stubInProcessBackend) HTTPCatalog(context.Context, string) ([]byte, error) { return nil, nil }
func (b *stubInProcessBackend) GRPCCatalog(context.Context, string) ([]byte, error) { return nil, nil }
func (b *stubInProcessBackend) DecideGRPC(context.Context, []byte, string, string) ([]byte, error) {
	return nil, pdpbackend.ErrUnsupported
}
func (b *stubInProcessBackend) IsFresh() bool { return b.fresh.Load() }
func (b *stubInProcessBackend) Close() error  { return nil }

func (b *stubInProcessBackend) DecideHTTP(_ context.Context, evidence []byte, _, _ string) ([]byte, int, error) {
	var in map[string]any
	if err := json.Unmarshal(evidence, &in); err != nil {
		return nil, 400, err
	}
	now := time.Now().UTC()
	out := map[string]any{
		"allowed":                  true,
		"reason":                   "rbac",
		"providerId":               in["providerId"],
		"pepClientId":              in["pepClientId"],
		"catalogGeneration":        in["catalogGeneration"],
		"catalogDigest":            in["catalogDigest"],
		"capabilityId":             in["capabilityId"],
		"capabilityVersion":        in["capabilityVersion"],
		"contractDigest":           in["contractDigest"],
		"actionId":                 "plant.read",
		"resourceType":             "plant",
		"resourceId":               in["resourceId"],
		"method":                   in["method"],
		"canonicalPath":            in["canonicalPath"],
		"canonicalQueryDigest":     in["canonicalQueryDigest"],
		"forwardedHeaderDigest":    in["forwardedHeaderDigest"],
		"bodyDigest":               in["bodyDigest"],
		"bodyLength":               in["bodyLength"],
		"providerCredentialDigest": in["providerCredentialDigest"],
		"providerSubject":          "user-1",
		"providerAudience":         "aud-1",
		"requestBinding":           in["requestBinding"],
		"principalDigest":          strings.Repeat("a", 64),
		"issuedAt":                 now.Format(time.RFC3339Nano),
		"expiresAt":                now.Add(5 * time.Second).Format(time.RFC3339Nano),
		"recordScope":              b.recordScope,
	}
	raw, err := json.Marshal(out)
	return raw, 0, err
}

func (b *stubInProcessBackend) ResolveRecordScope(context.Context, string, string, string, string, uint64) (*pdpbackend.ScopeSnapshot, error) {
	return b.snapshot, nil
}

func (b *stubInProcessBackend) VerifyResponseReferences(context.Context, string, string, []byte) ([]bool, bool, error) {
	return nil, false, pdpbackend.ErrUnsupported
}

func (b *stubInProcessBackend) BatchCheckProviderUser(_ context.Context, _ string, checks []byte, _, _ string) ([]byte, error) {
	b.batchCalls.Add(1)
	var req struct {
		Checks []struct {
			Action   string `json:"action"`
			Resource struct {
				ID string `json:"id"`
			} `json:"resource"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(checks, &req); err != nil {
		return nil, err
	}
	results := make([]map[string]any, len(req.Checks))
	for i, c := range req.Checks {
		allowed := false
		if b.childAllow != nil {
			allowed = b.childAllow[c.Resource.ID]
		} else if b.snapshot != nil {
			_, allowed = b.snapshot.IDSet[c.Resource.ID]
		}
		results[i] = map[string]any{"allowed": allowed, "reason": "rbac"}
	}
	return json.Marshal(map[string]any{"results": results, "pepPolicyRevision": 1})
}

func newListTestCapability(tenantField, totalOverflowMode, unauthorizedPolicy string) (*catalog, capability) {
	action := "plant.read"
	cap := capability{
		CapabilityID: "plant.list",
		Version:      1,
		Enabled:      true,
		AccessMode:   "authorized",
		Method:       http.MethodGet,
		PathTemplate: "/api/collections/plants/records",
		ActionID:     &action,
		Resource:     &resource{Type: "plant", ID: extractor{Kind: "constant", Value: "records"}},
		Query: queryPolicy{
			Mode: "exact",
			Parameters: []queryParam{
				{Name: "filter", Format: "text", MaxBytes: 4096},
				{Name: "sort", Format: "text", MaxBytes: 256},
				{Name: "page", Format: "uint"},
				{Name: "perPage", Format: "uint"},
				{Name: "skipTotal", Format: "bool"},
				{Name: "expand", Format: "text", MaxBytes: 256},
			},
		},
		Request:  requestPolicy{Body: "none"},
		Response: responsePolicy{MaxBytes: 2 << 20, Redirects: "deny"},
		RecordScope: &recordScopePolicy{
			FilterParameter: "filter",
			RowKey:          "id",
			Grammar:         "fexpr",
			MaxIDs:          250,
			MaxFilterBytes:  16384,
			AllowedFields:   []string{"id", "name", "organization"},
			SortParameter:   "sort",
			ContainerScope: &recordScopeContainer{
				ResourceType: "collection",
				ResourceID:   "plants",
				ActionID:     "plant.read",
				TenantField:  tenantField,
			},
			Pagination: &paginationPolicy{
				PageParameter:      "page",
				PageSizeParameter:  "perPage",
				SkipTotalParameter: "skipTotal",
				TotalOverflowMode:  totalOverflowMode,
			},
			ResponseEnvelope: &recordScopeEnvelope{
				RecordsPointer:  "/items",
				TotalItemsField: "totalItems",
				TotalPagesField: "totalPages",
				PageField:       "page",
				PerPageField:    "perPage",
			},
		},
		ResponseAuthorization: &responseAuthorizationPolicy{
			RootKey:            "plant",
			RecordsPointer:     "/items",
			ExpansionField:     "expand",
			QueryParameter:     "expand",
			MaxDepth:           2,
			MaxRecords:         2000,
			UnauthorizedPolicy: unauthorizedPolicy,
		},
	}
	cap.ContractDigest = capabilityDigest(cap)
	cat := &catalog{
		SchemaVersion: 1,
		ProviderID:    "prov-1",
		PepClientID:   "pep-1",
		Generation:    1,
		Capabilities:  []capability{cap},
		ResponseResources: []responseResource{
			{
				Key: "owner", ActionID: "owner.read", ResourceType: "owner",
				IDField: "id", IDFormat: "asciiToken", IdentityField: "collectionName", IdentityValue: "owners",
			},
			{
				Key: "plant", ActionID: "plant.read", ResourceType: "plant",
				IDField: "id", IDFormat: "asciiToken", IdentityField: "collectionName", IdentityValue: "plants",
				Relations: []responseRelation{{Field: "owner", TargetKey: "owner"}},
			},
		},
		IssuedAt:     time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:    time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		expiresAtRaw: time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		expiresAt:    time.Now().UTC().Add(time.Hour),
	}
	cat.CatalogDigest = catalogDigest(cat)
	return cat, cap
}

func TestTier0ContainerScopeAndEmptyShortCircuit(t *testing.T) {
	var upstreamCalls atomic.Int64
	var lastFilter string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		lastFilter = r.URL.Query().Get("filter")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"id":"p001","collectionName":"plants","name":"Alpha"}],"page":1,"perPage":30,"totalItems":1,"totalPages":1}`))
	}))
	defer upstream.Close()

	cat, _ := newListTestCapability("organization", "sentinel", "omit")
	backend := &stubInProcessBackend{recordScope: &recordScope{IDs: []string{}, ContainerAllowed: true}}
	backend.fresh.Store(true)

	p, err := New(config.ProxyConfig{
		AuthorizationMode: "forward-user", Enabled: true, ProviderID: "prov-1", PepClientID: "pep-1",
		Origin: upstream.URL, ExpectedCatalogDigest: cat.CatalogDigest, AppAuthKey: "k", AuthnLimiterKey: "l",
		MaxRequestBytes: 4096, MaxResponseBytes: 2 << 20, PublicAuthnGlobalCapacity: 64, PublicAuthnPeerCapacity: 8,
		PublicAuthnGlobalRefill: time.Second, PublicAuthnPeerRefill: time.Second,
	}, "", upstream.Client(), 8)
	if err != nil {
		t.Fatal(err)
	}
	p.active = cat
	p.SetBackend(backend)

	// 1. Tier 0 ContainerAllowed: pushes ONLY tenantField="org-1" (0 IDs).
	req := httptest.NewRequest(http.MethodGet, "/api/collections/plants/records?filter="+url.QueryEscape(`name="Alpha"`), nil)
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-Organization-ID", "org-1")
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Tier 0 status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(lastFilter, `organization="org-1"`) || strings.Contains(lastFilter, "id=") {
		t.Fatalf("expected 0-ID tenantField filter, got %q", lastFilter)
	}

	// 2. Empty short-circuit: 0 upstream calls!
	backend.recordScope = &recordScope{IDs: []string{}}
	before := upstreamCalls.Load()
	w2 := httptest.NewRecorder()
	p.Handler().ServeHTTP(w2, req)
	if w2.Code != http.StatusOK {
		t.Fatalf("Empty status=%d body=%s", w2.Code, w2.Body.String())
	}
	if upstreamCalls.Load() != before {
		t.Fatalf("expected 0 upstream calls on empty short-circuit, got %d", upstreamCalls.Load()-before)
	}
	if !strings.Contains(w2.Body.String(), `"totalItems":0`) {
		t.Fatalf("unexpected empty body: %s", w2.Body.String())
	}

	// 3. Stale in-process learner fails closed (503).
	backend.fresh.Store(false)
	w3 := httptest.NewRecorder()
	p.Handler().ServeHTTP(w3, req)
	if w3.Code != http.StatusServiceUnavailable {
		t.Fatalf("stale learner status=%d, want 503", w3.Code)
	}
}

func TestTier2InProcessStreamingAndSentinelTotal(t *testing.T) {
	// Simulate 5,000 upstream records where every 5th record (1,000 total) is authorized.
	const totalUpstream = 5000
	allRows := make([]map[string]any, totalUpstream)
	allowedSet := make(map[string]struct{}, 1000)
	sortedIDs := make([]string, 0, 1000)
	for i := 0; i < totalUpstream; i++ {
		id := fmt.Sprintf("p%05d", i)
		allRows[i] = map[string]any{"id": id, "collectionName": "plants", "name": fmt.Sprintf("Plant %05d", i), "organization": "org-1"}
		if i%5 == 0 {
			allowedSet[id] = struct{}{}
			sortedIDs = append(sortedIDs, id)
		}
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		perPage, _ := strconv.Atoi(r.URL.Query().Get("perPage"))
		if page <= 0 {
			page = 1
		}
		if perPage <= 0 {
			perPage = 30
		}
		start := (page - 1) * perPage
		end := start + perPage
		if start > len(allRows) {
			start = len(allRows)
		}
		if end > len(allRows) {
			end = len(allRows)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items":      allRows[start:end],
			"page":       page,
			"perPage":    perPage,
			"totalItems": len(allRows), // unfiltered upstream total — must NEVER leak!
			"totalPages": (len(allRows) + perPage - 1) / perPage,
		})
	}))
	defer upstream.Close()

	cat, _ := newListTestCapability("organization", "sentinel", "omit")
	backend := &stubInProcessBackend{
		recordScope: &recordScope{IDs: []string{}, Overflow: true},
		snapshot:    &pdpbackend.ScopeSnapshot{Slot: 1, SortedIDs: sortedIDs, IDSet: allowedSet},
	}
	backend.fresh.Store(true)

	p, err := New(config.ProxyConfig{
		AuthorizationMode: "forward-user", Enabled: true, ProviderID: "prov-1", PepClientID: "pep-1",
		Origin: upstream.URL, ExpectedCatalogDigest: cat.CatalogDigest, AppAuthKey: "k", AuthnLimiterKey: "l",
		MaxRequestBytes: 4096, MaxResponseBytes: 2 << 20, PublicAuthnGlobalCapacity: 64, PublicAuthnPeerCapacity: 8,
		PublicAuthnGlobalRefill: time.Second, PublicAuthnPeerRefill: time.Second,
	}, "", upstream.Client(), 8)
	if err != nil {
		t.Fatal(err)
	}
	p.active = cat
	p.SetBackend(backend)

	req := httptest.NewRequest(http.MethodGet, "/api/collections/plants/records?page=2&perPage=10", nil)
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-Organization-ID", "org-1")
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Tier 2 status=%d body=%s", w.Code, w.Body.String())
	}
	if w.Header().Get("X-Exposure-Total-Skipped") != "true" {
		t.Fatalf("expected X-Exposure-Total-Skipped=true, got %q", w.Header().Get("X-Exposure-Total-Skipped"))
	}
	var resp struct {
		Items      []map[string]any `json:"items"`
		TotalItems int              `json:"totalItems"`
		TotalPages int              `json:"totalPages"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 10 {
		t.Fatalf("got %d items, want 10", len(resp.Items))
	}
	// Page 2 (offset 10) of every-5th item starts at p00050.
	if resp.Items[0]["id"] != "p00050" || resp.Items[9]["id"] != "p00095" {
		t.Fatalf("unexpected page 2 items: first=%v last=%v", resp.Items[0]["id"], resp.Items[9]["id"])
	}
	if resp.TotalItems != -1 || resp.TotalPages != -1 {
		t.Fatalf("expected sentinel totals (-1/-1), got %d/%d", resp.TotalItems, resp.TotalPages)
	}
}

func TestTier2Mode2BChunkedKWayMerge(t *testing.T) {
	// Single-tenant (tenantField == ""), 450 authorized IDs -> Mode 2B chunked pushdown + k-way merge.
	allowedIDs := make([]string, 450)
	allowedSet := make(map[string]struct{}, 450)
	byID := make(map[string]map[string]any, 450)
	for i := 0; i < 450; i++ {
		id := fmt.Sprintf("p%04d", i)
		allowedIDs[i] = id
		allowedSet[id] = struct{}{}
		byID[id] = map[string]any{"id": id, "collectionName": "plants", "name": fmt.Sprintf("Name-%04d", 1000-i)}
	}
	sort.Strings(allowedIDs)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Parse compact id="..." clauses from filter.
		filter := r.URL.Query().Get("filter")
		var rows []map[string]any
		for _, id := range allowedIDs {
			if strings.Contains(filter, `id="`+id+`"`) {
				rows = append(rows, byID[id])
			}
		}
		// Sort descending by name as requested by ?sort=-name.
		sort.Slice(rows, func(i, j int) bool {
			return rows[i]["name"].(string) > rows[j]["name"].(string)
		})
		perPage, _ := strconv.Atoi(r.URL.Query().Get("perPage"))
		if perPage > 0 && len(rows) > perPage {
			rows = rows[:perPage]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"items": rows})
	}))
	defer upstream.Close()

	cat, _ := newListTestCapability("", "sentinel", "omit")
	backend := &stubInProcessBackend{
		recordScope: &recordScope{IDs: []string{}, Overflow: true},
		snapshot:    &pdpbackend.ScopeSnapshot{Slot: 1, SortedIDs: allowedIDs, IDSet: allowedSet},
	}
	backend.fresh.Store(true)

	p, err := New(config.ProxyConfig{
		AuthorizationMode: "forward-user", Enabled: true, ProviderID: "prov-1", PepClientID: "pep-1",
		Origin: upstream.URL, ExpectedCatalogDigest: cat.CatalogDigest, AppAuthKey: "k", AuthnLimiterKey: "l",
		MaxRequestBytes: 4096, MaxResponseBytes: 2 << 20, PublicAuthnGlobalCapacity: 64, PublicAuthnPeerCapacity: 8,
		PublicAuthnGlobalRefill: time.Second, PublicAuthnPeerRefill: time.Second,
	}, "", upstream.Client(), 8)
	if err != nil {
		t.Fatal(err)
	}
	p.active = cat
	p.SetBackend(backend)

	req := httptest.NewRequest(http.MethodGet, "/api/collections/plants/records?page=1&perPage=5&sort=-name", nil)
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-Organization-ID", "org-1")
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Mode 2B status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 5 || resp.Items[0]["id"] != "p0000" || resp.Items[4]["id"] != "p0004" {
		t.Fatalf("unexpected Mode 2B merged order: %+v", resp.Items)
	}
}

type sidecarListPDP struct {
	pdppb.UnimplementedPolicyDecisionPointServer
	allowedIDs map[string]bool
	batchCalls atomic.Int64
}

func (s *sidecarListPDP) DecideHttp(_ context.Context, in *pdppb.DecisionRequest) (*pdppb.DecisionResponse, error) {
	var f map[string]any
	if err := json.Unmarshal(in.EvidenceJson, &f); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	out := map[string]any{
		"allowed": true, "reason": "rbac",
		"providerId": f["providerId"], "pepClientId": f["pepClientId"],
		"catalogGeneration": f["catalogGeneration"], "catalogDigest": f["catalogDigest"],
		"capabilityId": f["capabilityId"], "capabilityVersion": f["capabilityVersion"],
		"contractDigest": f["contractDigest"], "actionId": "plant.read",
		"resourceType": "plant", "resourceId": f["resourceId"], "method": f["method"],
		"canonicalPath": f["canonicalPath"], "canonicalQueryDigest": f["canonicalQueryDigest"],
		"forwardedHeaderDigest": f["forwardedHeaderDigest"], "bodyDigest": f["bodyDigest"],
		"bodyLength": f["bodyLength"], "providerCredentialDigest": f["providerCredentialDigest"],
		"providerSubject": "sidecar-user", "providerAudience": "aud",
		"requestBinding": f["requestBinding"], "principalDigest": strings.Repeat("a", 64),
		"issuedAt": now.Format(time.RFC3339Nano), "expiresAt": now.Add(5 * time.Second).Format(time.RFC3339Nano),
		"recordScope": map[string]any{"ids": []string{}, "overflow": true},
	}
	b, err := json.Marshal(out)
	return &pdppb.DecisionResponse{DecisionJson: b}, err
}

func (s *sidecarListPDP) BatchCheckProviderUser(_ context.Context, in *pdppb.ProviderUserBatchRequest) (*pdppb.DecisionResponse, error) {
	s.batchCalls.Add(1)
	var req struct {
		Checks []struct {
			Resource struct {
				ID string `json:"id"`
			} `json:"resource"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(in.ChecksJson, &req); err != nil {
		return nil, err
	}
	res := make([]map[string]any, len(req.Checks))
	for i, c := range req.Checks {
		res[i] = map[string]any{"allowed": s.allowedIDs[c.Resource.ID], "reason": "rbac"}
	}
	b, err := json.Marshal(map[string]any{"results": res, "pepPolicyRevision": 1})
	return &pdppb.DecisionResponse{DecisionJson: b}, err
}

func TestTier2SidecarModeWithUserBatchCheckAndOmitRedaction(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"items":[
				{"id":"p1","collectionName":"plants","name":"A","owner":"o1","expand":{"owner":{"id":"o1","collectionName":"owners","name":"AllowedOwner"}}},
				{"id":"p2","collectionName":"plants","name":"B","owner":"o2","expand":{"owner":{"id":"o2","collectionName":"owners","name":"SecretOwner"}}},
				{"id":"p3","collectionName":"plants","name":"C"}
			],
			"page":1,"perPage":100,"totalItems":3,"totalPages":1
		}`))
	}))
	defer upstream.Close()

	pdpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sidecar := &sidecarListPDP{allowedIDs: map[string]bool{"p1": true, "p2": true, "o1": true}}
	pdpSrv := grpc.NewServer()
	pdppb.RegisterPolicyDecisionPointServer(pdpSrv, sidecar)
	go pdpSrv.Serve(pdpLn)
	defer func() { pdpSrv.Stop(); _ = pdpLn.Close() }()

	cat, _ := newListTestCapability("organization", "sentinel", "omit")
	p, err := New(config.ProxyConfig{
		AuthorizationMode: "forward-user", Enabled: true, ProviderID: "prov-1", PepClientID: "pep-1",
		Origin: upstream.URL, ExpectedCatalogDigest: cat.CatalogDigest, AppAuthKey: "k", AuthnLimiterKey: "l",
		MaxRequestBytes: 4096, MaxResponseBytes: 2 << 20, PublicAuthnGlobalCapacity: 64, PublicAuthnPeerCapacity: 8,
		PublicAuthnGlobalRefill: time.Second, PublicAuthnPeerRefill: time.Second,
	}, "", upstream.Client(), 8)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigureGRPCLearner(pdpLn.Addr().String(), "", "", 2*time.Second); err != nil {
		t.Fatal(err)
	}
	defer p.CloseGRPCLearner()
	p.active = cat

	req := httptest.NewRequest(http.MethodGet, "/api/collections/plants/records?page=1&perPage=10&expand=owner", nil)
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-Organization-ID", "org-1")
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Sidecar Tier 2 + omit status=%d body=%s", w.Code, w.Body.String())
	}
	if sidecar.batchCalls.Load() < 2 {
		t.Fatalf("expected UserBatchCheck for Tier 2 rows + expand refs, got %d calls", sidecar.batchCalls.Load())
	}
	var resp struct {
		Items      []map[string]any `json:"items"`
		TotalItems int              `json:"totalItems"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 2 || resp.TotalItems != 2 {
		t.Fatalf("expected 2 authorized items (p1, p2) with exact totalItems=2, got %d (total=%d)", len(resp.Items), resp.TotalItems)
	}
	// p1 keeps expanded owner o1; p2 omits unauthorized expanded owner o2!
	exp1, _ := resp.Items[0]["expand"].(map[string]any)
	if exp1["owner"] == nil {
		t.Fatalf("expected p1 to keep allowed expanded owner o1, got %+v", resp.Items[0])
	}
	exp2, _ := resp.Items[1]["expand"].(map[string]any)
	if _, stillHas := exp2["owner"]; stillHas {
		t.Fatalf("expected p2 to omit unauthorized expanded owner o2, got %+v", resp.Items[1])
	}
	if strings.Contains(w.Body.String(), "SecretOwner") {
		t.Fatalf("unauthorized expanded child leaked into response: %s", w.Body.String())
	}
}
