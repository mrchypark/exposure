package capability

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
)

func mutationScopeCapability(method string) capability {
	c := organizationPolicyCapability("required")
	c.Method = method
	c.Request.Body, c.Request.MaxBytes = "json", 65536
	c.RecordScope = &recordScopePolicy{Mutation: true, Transport: "header-json", ScopeHeader: "X-Authz-Scope", Grammar: "json", MaxIDs: 5000, RowKey: "parent", AllowedFields: []string{"parent"}}
	if method == "DELETE" {
		c.Request.Body, c.Request.MaxBytes = "none", 0
	}
	return c
}

func TestMutationScopeRequiresExplicitBoundedPolicy(t *testing.T) {
	for _, method := range []string{"POST", "PATCH", "DELETE"} {
		if err := validateRecordScope(mutationScopeCapability(method)); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
	}
	for name, change := range map[string]func(*capability){
		"missing opt-in": func(c *capability) { c.RecordScope.Mutation = false },
		"put":            func(c *capability) { c.Method = "PUT" },
		"get":            func(c *capability) { c.Method = "GET" },
		"legacy":         func(c *capability) { c.RecordScope.Transport = ""; c.RecordScope.Grammar = "fexpr" },
		"extractor":      func(c *capability) { c.Resource.ID.Kind = "pathSegment" },
		"unbounded body": func(c *capability) { c.Request.MaxBytes = 0 },
		"opaque":         func(c *capability) { c.Request.Body = "opaque" },
		"overflow":       func(c *capability) { c.RecordScope.MaxIDs = 5001 },
		"query":          func(c *capability) { c.Query.Mode = "exact" },
		"context":        func(c *capability) { c.RecordScope.ContextParameters = []string{"hint"} },
		"filter role":    func(c *capability) { c.RecordScope.FilterParameter = "filter" },
		"projection":     func(c *capability) { c.RecordScope.ProjectionParameter = "fields" },
	} {
		t.Run(name, func(t *testing.T) {
			c := mutationScopeCapability("PATCH")
			change(&c)
			if validateRecordScope(c) == nil {
				t.Fatal("unsafe mutation policy admitted")
			}
		})
	}
	p := mutationScopeCapability("PATCH").RecordScope
	ids := []string{"parent-a", "parent-b"}
	scope := &recordScope{IDs: ids, Digest: scopeIDsDigest(ids)}
	if raw, err := applyRecordScope("", p, scope); err != nil || raw != "" {
		t.Fatal("bound scope changed request", err)
	}
	if _, err := applyRecordScope("parent=foreign", p, scope); err == nil {
		t.Fatal("mutation query admitted")
	}
	scope.Digest = "forged"
	if _, err := applyRecordScope("", p, scope); err == nil {
		t.Fatal("forged scope admitted")
	}
}

func TestScopeContextParametersAreExplicitAndBounded(t *testing.T) {
	makeRead := func() capability {
		c := organizationPolicyCapability("required")
		c.Method, c.Request.Body, c.Request.MaxBytes = "GET", "none", 0
		c.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "filter", Format: "text", MaxBytes: 3500}, {Name: "filterId", Format: "pocketbaseId"}, {Name: "plantId", Format: "pocketbaseId"}}}
		c.RecordScope = &recordScopePolicy{Transport: "header-json", ScopeHeader: "X-Authz-Scope", Grammar: "json", MaxIDs: 5000, RowKey: "parent", AllowedFields: []string{"parent"}, FilterParameter: "filter", MaxFilterBytes: 3500, ContextParameters: []string{"filterId", "plantId"}}
		return c
	}
	if err := validateRecordScope(makeRead()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*capability){
		"undeclared":     func(c *capability) { c.RecordScope.ContextParameters = []string{"missing"} },
		"duplicate":      func(c *capability) { c.RecordScope.ContextParameters = []string{"plantId", "plantId"} },
		"unordered":      func(c *capability) { c.RecordScope.ContextParameters = []string{"plantId", "filterId"} },
		"role collision": func(c *capability) { c.RecordScope.ContextParameters = []string{"filter"} },
		"repeated":       func(c *capability) { c.Query.Parameters[1].Repeated = true },
		"legacy": func(c *capability) {
			c.RecordScope.Transport = ""
			c.RecordScope.ScopeHeader = ""
			c.RecordScope.Grammar = "fexpr"
			c.RecordScope.MaxIDs = 100
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := makeRead()
			change(&c)
			if validateRecordScope(c) == nil {
				t.Fatal("unsafe context admitted")
			}
		})
	}
	p := makeRead().RecordScope
	p.AllowedFields = []string{"metadata", "parent"}
	p.ProjectionParameter = "fields"
	if err := validateScopeRequest("fields=metadata.address,metadata.time_zone", p); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"fields=private.email", "fields=metadata..address", "fields=metadata.*", "fields=metadata:json", "fields=metadata.address,metadata.address"} {
		if validateScopeRequest(raw, p) == nil {
			t.Fatalf("unsafe projection %q admitted", raw)
		}
	}
}

func TestActualMigrationCatalogScopeAdmission(t *testing.T) {
	path := os.Getenv("PATCH_DATA_COMPAT_CATALOG")
	if path == "" {
		t.Skip("actual migration catalog supplied by the coordinated frozen run")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		SchemaVersion     uint64             `json:"schemaVersion"`
		Generation        uint64             `json:"generation"`
		Capabilities      []capability       `json:"capabilities"`
		ResponseResources []responseResource `json:"responseResources"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Capabilities) != 35 {
		t.Fatalf("want actual 35 capabilities, got %d", len(c.Capabilities))
	}
	// The supplied artifact is a staged generation, not a published PEP catalog.
	// Add only publication metadata; preserve its actual capability contracts.
	published := catalog{
		SchemaVersion: c.SchemaVersion, Generation: c.Generation,
		ProviderID: "catalog-admission-provider", PepClientID: "catalog-admission-pep",
		Capabilities: c.Capabilities, ResponseResources: c.ResponseResources,
		AuthorizationMode: "application", PepPolicyRevision: 1,
		ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
	}
	published.CatalogDigest = catalogDigest(&published)
	cfg := config.ProxyConfig{
		ProviderID: published.ProviderID, PepClientID: published.PepClientID,
		ExpectedCatalogDigest: published.CatalogDigest,
		CredentialMode:        "trusted", AuthorizationMode: "service-token", AuthorizationContext: true,
		MaxRequestBytes: 8 << 20, MaxResponseBytes: 16 << 20,
	}
	t.Run("runtime ceilings admit actual catalog", func(t *testing.T) {
		p := &Proxy{cfg: cfg}
		if err := p.validateCatalog(&published); err != nil {
			t.Fatalf("runtime 8MiB request/16MiB response ceilings: %v", err)
		}
	})
	t.Run("default response ceiling rejects actual catalog", func(t *testing.T) {
		defaults := cfg
		defaults.MaxRequestBytes, defaults.MaxResponseBytes = 4<<20, 4<<20
		p := &Proxy{cfg: defaults}
		if err := p.validateCatalog(&published); err == nil || !strings.Contains(err.Error(), "capability response exceeds configured bound") {
			t.Fatalf("default 4MiB response ceiling must reject oversized catalog: %v", err)
		}
	})
	for _, cap := range c.Capabilities {
		if err := validateCapability(cap); err != nil {
			t.Fatalf("%s: %v", cap.CapabilityID, err)
		}
		if cap.ContractDigest != capabilityDigest(cap) {
			t.Fatalf("%s actual contract digest mismatch", cap.CapabilityID)
		}
		if cap.RecordScope == nil || cap.RecordScope.ProjectionParameter == "" {
			continue
		}
		query := ""
		if cap.Resource.Type == "temporary_plants" {
			query = "fields=id,name,metadata.address,metadata.time_zone,metadata.timezone"
		}
		if cap.Resource.Type == "groupconditions" {
			query = "plantId=pln000000000001&filterId=grp000000000001&fields=id,plant,name,conditions,created,updated"
		}
		if query == "" {
			continue
		}
		if err := validateScopeRequest(query, cap.RecordScope); err != nil {
			t.Fatalf("actual %s caller: %v", cap.CapabilityID, err)
		}
	}
}

func TestMutationScopeDecisionIsRequestBound(t *testing.T) {
	for _, method := range []string{"POST", "PATCH", "DELETE"} {
		for _, tamper := range []string{"", "method", "canonicalPath", "bodyDigest", "providerSubject", "requestBinding", "scope"} {
			t.Run(method+"/"+tamper, func(t *testing.T) {
				cap := mutationScopeCapability(method)
				cap.Request.Authorization = "service-token"
				cap.ContractDigest = capabilityDigest(cap)
				cat := organizationPolicyCatalog(cap)
				cat.AuthorizationMode, cat.PepPolicyRevision = "user", 1
				cat.CatalogDigest = catalogDigest(cat)
				body := `{"parent":"parent-a","name":"row"}`
				if method == "DELETE" {
					body = ""
				}
				calls := 0
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					raw, _ := io.ReadAll(r.Body)
					var auth backendAuthorization
					if r.Method != method || r.URL.Path != cap.PathTemplate || string(raw) != body || strictJSON([]byte(r.Header.Get("X-Authz-Scope")), &auth) != nil || auth.IDs == nil || len(*auth.IDs) != 1 || (*auth.IDs)[0] != "parent-a" || auth.Method != method || auth.BodyDigest != shaText(body) {
						t.Error("mutation context or native request changed")
					}
					_, _ = w.Write([]byte(`{"ok":true}`))
				}))
				defer up.Close()
				grant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasPrefix(r.URL.Path, "/api/v2/http-capabilities/catalog/") {
						_ = json.NewEncoder(w).Encode(cat)
						return
					}
					var in map[string]any
					_ = json.NewDecoder(r.Body).Decode(&in)
					allowed := true
					rec := httptest.NewRecorder()
					echoDecisionMap(t, &allowed, in, "self", *cap.ActionID)(rec, r)
					var out map[string]any
					_ = json.Unmarshal(rec.Body.Bytes(), &out)
					out["wireVersion"], out["pepPolicyRevision"] = 2, 1
					ids := []string{"parent-a"}
					out["recordScope"] = recordScope{IDs: ids, Digest: scopeIDsDigest(ids)}
					if tamper == "scope" {
						out["recordScope"] = recordScope{IDs: ids, Digest: "forged"}
					} else if tamper != "" {
						out[tamper] = "forged"
					}
					_ = json.NewEncoder(w).Encode(out)
				}))
				defer grant.Close()
				cfg := config.ProxyConfig{CredentialMode: "trusted", TrustedGatewayKey: strings.Repeat("g", 32), TrustedClientID: "gateway", AuthorizationMode: "service-token", UpstreamToken: "synthetic-master", AuthorizationContext: true, ProviderID: cat.ProviderID, PepClientID: cat.PepClientID, ExpectedCatalogDigest: cat.CatalogDigest, Origin: up.URL, MaxRequestBytes: 65536, MaxResponseBytes: 65536}
				proxy, err := New(cfg, grant.URL, grant.Client(), 1)
				if err != nil {
					t.Fatal(err)
				}
				if err = proxy.Refresh(context.Background()); err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(method, cap.PathTemplate, strings.NewReader(body))
				if body != "" {
					req.Header.Set("Content-Type", "application/json")
				}
				req.Header.Set("X-Grant-Gateway-Key", cfg.TrustedGatewayKey)
				req.Header.Set("X-Operable-Subject", "canonical/user")
				req.Header.Set("X-Organization-ID", "org")
				w := httptest.NewRecorder()
				proxy.Handler().ServeHTTP(w, req)
				if tamper == "" && (w.Code != 200 || calls != 1) {
					t.Fatalf("positive status=%d upstream=%d", w.Code, calls)
				}
				if tamper != "" && (w.Code < 400 || calls != 0) {
					t.Fatalf("tampered status=%d upstream=%d", w.Code, calls)
				}
			})
		}
	}
}
