package capability

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
)

func TestHeaderScopeBudgetsAndLegacyWire(t *testing.T) {
	p := testScopePolicy()
	p.Transport = "header-json"
	p.ScopeHeader = "X-Authz-Scope"
	p.Grammar = "json"
	p.MaxIDs = 5000
	p.MaxFilterBytes = 3500
	ids := make([]string, 1080)
	for i := range ids {
		ids[i] = fmt.Sprintf("r%014d", i)
	}
	scope := &recordScope{IDs: ids, Digest: scopeIDsDigest(ids)}
	raw := "page=2&sort=-name&filter=name%3D%27a%27"
	got, e := applyRecordScope(raw, p, scope)
	if e != nil || got != raw {
		t.Fatal("1080 scope rewritten or denied")
	}
	data, _ := json.Marshal(scope)
	t.Logf("1080 IDs serialized scope bytes=%d", len(data))
	scope.Digest = "sha256:" + strings.Repeat("0", 64)
	if _, e = applyRecordScope(raw, p, scope); e == nil {
		t.Fatal("tampered scope digest admitted")
	}
	scope.IDs = []string{"z", "a"}
	scope.Digest = scopeIDsDigest(scope.IDs)
	if _, e = applyRecordScope(raw, p, scope); e == nil {
		t.Fatal("unordered scope admitted")
	}
	scope.IDs = []string{}
	scope.Digest = scopeIDsDigest(scope.IDs)
	if _, e = applyRecordScope("", p, scope); e != nil {
		t.Fatal("empty scope denied")
	}
	scope.IDs = make([]string, 5001)
	if _, e = applyRecordScope("", p, scope); e == nil {
		t.Fatal("count overflow admitted")
	}
	scope.IDs = make([]string, 1000)
	for i := range scope.IDs {
		scope.IDs[i] = fmt.Sprintf("%04d", i) + strings.Repeat("x", 200)
	}
	scope.Digest = scopeIDsDigest(scope.IDs)
	if _, e = applyRecordScope("", p, scope); e == nil {
		t.Fatal("byte overflow admitted")
	}
	b, _ := json.Marshal(testScopePolicy())
	if strings.Contains(string(b), "transport") || strings.Contains(string(b), "scopeHeader") {
		t.Fatal("legacy digest wire changed")
	}
}
func TestBackendAuthorizationAfterBoundDecision(t *testing.T) {
	for _, mode := range []string{"allow", "deny", "wrong-subject", "wrong-method", "wrong-credential", "wrong-body", "wrong-resource", "wrong-binding", "scope-digest", "spoof-header", "empty", "context-overflow", "decision-overflow"} {
		t.Run(mode, func(t *testing.T) {
			action := "data.rows.list"
			cap := organizationPolicyCapability("required")
			cap.Method = "GET"
			cap.PathTemplate = "/rows"
			cap.CapabilityID = "rows-list"
			cap.ActionID = &action
			cap.Request.Authorization = "service-token"
			cap.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "filter", Format: "text", MaxBytes: 3500}, {Name: "sort", Format: "text", MaxBytes: 128}, {Name: "page", Format: "uint"}}}
			policy := testScopePolicy()
			policy.Transport = "header-json"
			policy.ScopeHeader = "X-Authz-Scope"
			policy.Grammar = "json"
			policy.MaxIDs = 5000
			policy.Pagination = &paginationPolicy{PageParameter: "page"}
			cap.RecordScope = policy
			cap.ContractDigest = capabilityDigest(cap)
			cat := organizationPolicyCatalog(cap)
			cat.AuthorizationMode = "user"
			cat.PepPolicyRevision = 1
			cat.CatalogDigest = catalogDigest(cat)
			ids := make([]string, 1080)
			for i := range ids {
				ids[i] = fmt.Sprintf("r%014d", i)
			}
			if mode == "empty" {
				ids = []string{}
			}
			calls := 0
			headerBytes := 0
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Header.Get("Authorization") != "synthetic-master" {
					t.Error("master substitution missing")
				}
				for _, h := range []string{"Cookie", "X-Grant-Gateway-Key", "X-Grant-Subject"} {
					if r.Header.Get(h) != "" {
						t.Error("untrusted credential leaked")
					}
				}
				var a backendAuthorization
				b := []byte(r.Header.Get("X-Authz-Scope"))
				headerBytes = len(b)
				if strictJSON(b, &a) != nil || a.Subject != "canonical/user" || a.ActionID != action || a.Path != "/rows" || a.Method != "GET" || a.RawQueryDigest != shaText("page=2&sort=-name") || a.BodyDigest != shaBytes(nil) || a.IDs == nil || len(*a.IDs) != len(ids) || a.ScopeDigest != scopeIDsDigest(ids) {
					t.Error("backend context not bound")
				}
				_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
			}))
			defer upstream.Close()
			allowed := mode != "deny"
			grant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/api/v2/http-capabilities/catalog/") {
					_ = json.NewEncoder(w).Encode(cat)
					return
				}
				var in map[string]any
				_ = json.NewDecoder(r.Body).Decode(&in)
				rec := httptest.NewRecorder()
				echoDecisionMap(t, &allowed, in, "self", action)(rec, r)
				var out map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &out)
				out["wireVersion"] = 2
				out["pepPolicyRevision"] = 1
				scope := recordScope{IDs: ids, Digest: scopeIDsDigest(ids)}
				out["recordScope"] = scope
				switch mode {
				case "wrong-subject":
					out["providerSubject"] = "attacker"
				case "wrong-method":
					out["method"] = "POST"
				case "wrong-credential":
					out["providerCredentialDigest"] = credentialDigest("other")
				case "wrong-body":
					out["bodyDigest"] = shaText("other")
				case "wrong-resource":
					out["resourceId"] = "other"
				case "wrong-binding":
					out["requestBinding"] = "other"
				case "scope-digest":
					scope.Digest = "wrong"
					out["recordScope"] = scope
				case "context-overflow":
					out["providerSubject"] = strings.Repeat("x", 65000)
				}
				if mode == "decision-overflow" {
					b, err := json.Marshal(out)
					if err != nil || len(b) > 64<<10 {
						t.Fatal("invalid overflow fixture", err)
					}
					_, _ = w.Write(b)
					_, _ = io.WriteString(w, strings.Repeat(" ", (64<<10)-len(b))+"{}")
					return
				}
				_ = json.NewEncoder(w).Encode(out)
			}))
			defer grant.Close()
			cfg := config.ProxyConfig{CredentialMode: "trusted", TrustedGatewayKey: strings.Repeat("g", 32), TrustedClientID: "gateway", AuthorizationMode: "service-token", UpstreamToken: "synthetic-master", AuthorizationContext: true, ProviderID: cat.ProviderID, PepClientID: cat.PepClientID, ExpectedCatalogDigest: cat.CatalogDigest, Origin: upstream.URL, MaxResponseBytes: 65536}
			p, e := New(cfg, grant.URL, grant.Client(), 1)
			if e != nil {
				t.Fatal(e)
			}
			if e = p.Refresh(context.Background()); e != nil {
				t.Fatal(e)
			}
			r := httptest.NewRequest("GET", "/rows?page=2&sort=-name", nil)
			r.Header.Set("X-Grant-Gateway-Key", cfg.TrustedGatewayKey)
			r.Header.Set("X-Operable-Subject", "canonical/user")
			r.Header.Set("X-Organization-ID", "org")
			if mode == "spoof-header" {
				r.Header.Set("X-Authz-Scope", "{}")
			}
			w := httptest.NewRecorder()
			p.Handler().ServeHTTP(w, r)
			if mode == "allow" || mode == "empty" {
				if w.Code != 200 || calls != 1 || headerBytes == 0 {
					t.Fatalf("allow status=%d calls=%d", w.Code, calls)
				}
				t.Logf("scope context bytes=%d", headerBytes)
			} else if w.Code < 400 || calls != 0 {
				t.Fatalf("denial status=%d calls=%d", w.Code, calls)
			}
			if mode == "decision-overflow" && w.Code != 502 {
				t.Fatalf("oversized decision status=%d, want 502", w.Code)
			}
		})
	}
}
func TestBackendContextOverflowAndExpiredBeforeForward(t *testing.T) {
	calls := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	defer up.Close()
	p, e := New(config.ProxyConfig{Origin: up.URL, AuthorizationMode: "service-token", UpstreamToken: "synthetic-master", AuthorizationContext: true}, "", up.Client(), 1)
	if e != nil {
		t.Fatal(e)
	}
	for _, size := range []int{1, 65000} {
		r := httptest.NewRequest("GET", "/items", nil)
		a := &backendAuthorization{SchemaVersion: 1, Subject: strings.Repeat("s", size)}
		r = r.WithContext(context.WithValue(r.Context(), backendAuthorizationKey{}, a))
		r = r.WithContext(context.WithValue(r.Context(), authorizationExpiryKey{}, time.Now().Add(-time.Second)))
		w := httptest.NewRecorder()
		p.forward(w, r, capability{Method: "GET", AccessMode: "authorized"}, "", http.Header{}, nil)
		if w.Code < 400 || calls != 0 {
			t.Fatal("expired or oversized context forwarded")
		}
	}
}

func TestHeaderScopeRequiresAdapterAndFilterBudget(t *testing.T) {
	policy := testScopePolicy()
	policy.Transport = "header-json"
	policy.ScopeHeader = "X-Authz-Scope"
	policy.Grammar = "json"
	policy.MaxIDs = 5000
	policy.MaxFilterBytes = 10
	if e := validateScopeRequest("filter=name%3D%27too-long%27", policy); e == nil {
		t.Fatal("client filter byte budget bypassed")
	}
	cap := organizationPolicyCapability("required")
	cap.RecordScope = policy
	cat := organizationPolicyCatalog(cap)
	p := &Proxy{cfg: config.ProxyConfig{AuthorizationContext: false, ProviderID: cat.ProviderID, PepClientID: cat.PepClientID, ExpectedCatalogDigest: cat.CatalogDigest}}
	if e := p.validateCatalog(cat); e == nil || e.Error() != "header scope requires backend authorization context" {
		t.Fatal("scope catalog admitted without adapter context")
	}
	p.cfg.AuthorizationContext = true
	cap.RecordScope = testScopePolicy()
	cat.Capabilities = []capability{cap}
	if e := p.validateCatalog(cat); e == nil || e.Error() != "backend authorization context requires header-json scope transport" {
		t.Fatal("rewritten query scope admitted with original-query backend context", e)
	}
}

func TestProjectionParameterCrossDTOWireAndNativeAdapter(t *testing.T) {
	p := &recordScopePolicy{Transport: "header-json", ScopeHeader: "X-Authz-Scope", FilterParameter: "filter", RowKey: "id", Grammar: "json", MaxIDs: 5000, MaxFilterBytes: 3500, AllowedFields: []string{"id", "name"}, ProjectionParameter: "fields"}
	b, _ := json.Marshal(p)
	const expected = `{"transport":"header-json","scopeHeader":"X-Authz-Scope","filterParameter":"filter","rowKey":"id","grammar":"json","maxIds":5000,"maxFilterBytes":3500,"allowedFields":["id","name"],"projectionParameter":"fields"}`
	if string(b) != expected || shaBytes(b) != "sha256:0be084ced72b010aad84778cc4cf0c4fa8c997a663c6936cf658844966952b95" {
		t.Fatal("Grant/Exposure projection serialization drift")
	}
	cap := organizationPolicyCapability("required")
	cap.Method = "GET"
	cap.RecordScope = p
	cap.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "fields", Format: "text", MaxBytes: 512}, {Name: "filter", Format: "text", MaxBytes: 3500}}}
	if e := validateRecordScope(cap); e != nil {
		t.Fatal(e)
	}
	if e := validateScopeRequest("fields=id,name&filter=name%3Alower%3D%27allowed%27", p); e != nil {
		t.Fatal("native adapter syntax rejected before backend", e)
	}
	for _, raw := range []string{"fields=id,private", "fields=id,id", "fields=*", "fields=relation.private"} {
		if validateScopeRequest(raw, p) == nil {
			t.Fatal("invalid projection admitted")
		}
	}
	p.ProjectionParameter = "filter"
	if validateRecordScope(cap) == nil {
		t.Fatal("colliding projection role admitted")
	}
	p.ProjectionParameter = ""
	b, _ = json.Marshal(p)
	if strings.Contains(string(b), "projectionParameter") {
		t.Fatal("legacy omitted wire changed")
	}
}
