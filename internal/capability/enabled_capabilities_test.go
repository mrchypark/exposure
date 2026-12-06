package capability

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func partitionCatalog(t *testing.T) (*catalog, []string) {
	t.Helper()
	ids := make([]string, 35)
	for i := range ids {
		ids[i] = fmt.Sprintf("native_%02d.read", i)
	}
	if file := os.Getenv("EXPOSURE_ROOT_ENABLED_CAPABILITIES_FILE"); file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		ids = strings.Split(strings.TrimSuffix(string(raw), "\n"), ",")
		if len(ids) != 35 {
			t.Fatal("expected owner original35 IDs")
		}
	}
	caps := make([]capability, 0, 36)
	action := "users.read"
	root := ""
	for i, id := range ids {
		c := organizationPolicyCapability("optional")
		c.CapabilityID = id
		c.ActionID = &action
		c.Method = "GET"
		c.PathTemplate = fmt.Sprintf("/native/%d", i)
		c.Request = requestPolicy{Body: "none", Authorization: "service-token"}
		c.Response = responsePolicy{MaxBytes: 1 << 20, ForwardHeaders: []string{"content-type"}, Redirects: "deny"}
		c.ResponseProjection = &responseProjectionPolicy{RecordPointer: &root, Fields: []string{"id"}}
		c.ContractDigest = capabilityDigest(c)
		caps = append(caps, c)
	}
	c := caps[0]
	c.CapabilityID = "directory.membership-selection"
	c.Method = "POST"
	c.PathTemplate = "/private/selection"
	c.Request = requestPolicy{Body: "json", MaxBytes: 2048, ForwardHeaders: []string{"content-type"}, Authorization: "trusted-identity"}
	c.ResponseProjection = nil
	c.Response.MaxBytes = 65536
	c.ContractDigest = capabilityDigest(c)
	caps = append(caps, c)
	cat := organizationPolicyCatalog(caps[0])
	cat.ProviderID = "shared"
	cat.Capabilities = caps
	cat.AuthorizationMode = "user"
	cat.PepPolicyRevision = 1
	cat.CatalogDigest = catalogDigest(cat)
	return cat, ids
}

func TestEnabledCapabilitiesMixedProviderHTTP(t *testing.T) {
	cat, rootIDs := partitionCatalog(t)
	raw, err := typedCatalogJSON(cat)
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := json.Marshal(map[string]any{"sub": "external-user", "iss": "https://issuer.example", "exp": time.Now().Unix() + 120})
	auth := "Bearer " + base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims) + ".checked-online"
	verifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != auth {
			w.WriteHeader(401)
			return
		}
		_, _ = io.WriteString(w, `{"sub":"external-user"}`)
	}))
	defer verifier.Close()
	profile := credentialProfile{Algorithm: "HS256", HeaderType: "JWT", SubjectClaim: "sub", SubjectPrefix: "issuer/", Claims: map[string]string{"iss": "https://issuer.example"}, OnlineMode: "bearer-json", OnlineURL: verifier.URL, AuthorizationScheme: "Bearer", ResponseSubjectPointer: "/sub"}
	var decisions, rootCalls, selectorCalls atomic.Int32
	rootBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rootCalls.Add(1)
		if r.Header.Get("Authorization") != "synthetic-master" || r.Header.Get("X-Original-Credential") != auth || r.Header.Get("X-Grant-Subject") != "" {
			t.Error("root original/provider identity changed")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"public-id","private":"strip"}`)
	}))
	defer rootBackend.Close()
	body := `{"action":"users.read","resource":{"provider":"shared","type":"workspace","id":"self"},"scope":"full"}`
	selectorBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		selectorCalls.Add(1)
		data, _ := io.ReadAll(r.Body)
		if string(data) != body || r.Header.Get("Authorization") != "" || r.Header.Get("X-Grant-Gateway-Key") != strings.Repeat("g", 32) || r.Header.Get("X-Grant-Subject") != "issuer/external-user" || r.Header.Get("X-Grant-Client-ID") != "gateway" || r.Header.Get("X-Grant-App-Auth-Key") != "synthetic-app-key" {
			t.Error("selector verified gateway/app-key/body transport changed")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"subjectIds":[]}`)
	}))
	defer selectorBackend.Close()
	allow := true
	grant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			_, _ = w.Write(raw)
			return
		}
		decisions.Add(1)
		var in map[string]any
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			t.Error("invalid decision body")
			w.WriteHeader(500)
			return
		}
		if in["catalogDigest"] != cat.CatalogDigest || in["providerId"] != cat.ProviderID || r.Header.Get("X-Grant-Subject") != "issuer/external-user" || in["providerCredentialDigest"] != credentialDigest(auth) {
			t.Error("full catalog/original principal binding changed")
		}
		rec := httptest.NewRecorder()
		echoDecisionMap(t, &allow, in, "self", "users.read")(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		out["wireVersion"] = 2
		out["pepPolicyRevision"] = 1
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer grant.Close()
	proxies := make([]*Proxy, 0, 2)
	for i, mode := range []string{"service-token", "trusted-identity"} {
		cfg := verifierConfig(t, []credentialProfile{profile})
		cfg.AuthorizationMode = mode
		cfg.ProviderID = cat.ProviderID
		cfg.PepClientID = cat.PepClientID
		cfg.ExpectedCatalogDigest = cat.CatalogDigest
		cfg.MaxResponseBytes = 2 << 20
		if i == 0 {
			cfg.Origin = rootBackend.URL
			cfg.EnabledCapabilities = slices.Clone(rootIDs)
			cfg.ForwardedAuthorizationHeader = "X-Original-Credential"
			cfg.ForwardedAuthorizationCapabilities = []string{rootIDs[0]}
		} else {
			cfg.Origin = selectorBackend.URL
			cfg.EnabledCapabilities = []string{"directory.membership-selection"}
			cfg.UpstreamToken = "synthetic-app-key"
			cfg.UpstreamTokenHeader = "X-Grant-App-Auth-Key"
			cfg.MaxResponseBytes = 65536
		}
		p, err := New(cfg, grant.URL, grant.Client(), 2)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Refresh(context.Background()); err != nil {
			t.Fatal(mode, err)
		}
		want := 35
		if i == 1 {
			want = 1
		}
		if !p.Ready() || len(p.routes) != want || len(p.active.Capabilities) != 36 || p.active.CatalogDigest != cat.CatalogDigest || catalogDigest(p.active) != cat.CatalogDigest {
			t.Fatal("partition mutated full catalog or route index")
		}
		proxies = append(proxies, p)
	}
	rootHTTP := httptest.NewServer(proxies[0].Handler())
	defer rootHTTP.Close()
	selectorHTTP := httptest.NewServer(proxies[1].Handler())
	defer selectorHTTP.Close()
	send := func(origin, method, path, data string) (int, string) {
		r, _ := http.NewRequest(method, origin+path, strings.NewReader(data))
		r.Header.Set("Authorization", auth)
		if data != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, data := send(rootHTTP.URL, "GET", "/native/0", ""); code != 200 || data != `{"id":"public-id"}` {
		t.Fatal("root served request", code, data)
	}
	if code, _ := send(selectorHTTP.URL, "POST", "/private/selection", body); code != 200 {
		t.Fatal("selector served request", code)
	}
	before := decisions.Load()
	if code, _ := send(rootHTTP.URL, "POST", "/private/selection", body); code != 404 {
		t.Fatal("root leaked selector route", code)
	}
	if code, _ := send(selectorHTTP.URL, "GET", "/native/0", ""); code != 404 {
		t.Fatal("selector leaked native route", code)
	}
	if decisions.Load() != before || rootCalls.Load() != 1 || selectorCalls.Load() != 1 {
		t.Fatal("unselected route reached Grant/backend")
	}
	for _, p := range proxies {
		all := &Proxy{cfg: p.cfg}
		all.cfg.EnabledCapabilities = nil
		if all.acceptCatalog(raw) == nil {
			t.Fatal("default ALL mixed-mode behavior changed")
		}
	}
	for _, tc := range []struct {
		name   string
		ids    []string
		change func(*catalog)
	}{
		{name: "unknown", ids: []string{"missing"}},
		{name: "case-alias", ids: []string{strings.ToUpper(rootIDs[0])}},
		{name: "selected-mode-mismatch", ids: []string{"directory.membership-selection"}},
		{name: "disabled", ids: rootIDs, change: func(c *catalog) {
			c.Capabilities[0].Enabled = false
			c.Capabilities[0].ContractDigest = capabilityDigest(c.Capabilities[0])
			c.CatalogDigest = catalogDigest(c)
		}},
		{name: "unselected-schema", ids: rootIDs, change: func(c *catalog) {
			c.Capabilities[35].Request.Authorization = "invented"
			c.Capabilities[35].ContractDigest = capabilityDigest(c.Capabilities[35])
			c.CatalogDigest = catalogDigest(c)
		}},
		{name: "unselected-contract", ids: rootIDs, change: func(c *catalog) {
			c.Capabilities[35].ContractDigest = shaText("bad")
			c.CatalogDigest = catalogDigest(c)
		}},
		{name: "fake-sliced-digest", ids: rootIDs, change: func(c *catalog) {
			subset := *c
			subset.Capabilities = c.Capabilities[:35]
			c.CatalogDigest = catalogDigest(&subset)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := *cat
			candidate.Capabilities = slices.Clone(cat.Capabilities)
			if tc.change != nil {
				tc.change(&candidate)
			}
			p := &Proxy{cfg: proxies[0].cfg}
			p.cfg.EnabledCapabilities = tc.ids
			p.cfg.ForwardedAuthorizationCapabilities = nil
			p.cfg.ForwardedAuthorizationHeader = ""
			p.cfg.ExpectedCatalogDigest = candidate.CatalogDigest
			b, _ := typedCatalogJSON(candidate)
			if p.acceptCatalog(b) == nil || p.Ready() {
				t.Fatal("invalid full catalog/selection admitted")
			}
		})
	}
	t.Logf("SAME provider=%s digest=%s full36 retained; root35/selector1 HTTP200; unserved404 no decisions/backends; original identity+Appkey checked", cat.ProviderID, cat.CatalogDigest)
}

func TestEnabledCapabilitiesBatchClosure(t *testing.T) {
	cat := batchTestCatalog()
	p := &Proxy{}
	p.cfg.ProviderID = cat.ProviderID
	p.cfg.PepClientID = cat.PepClientID
	p.cfg.ExpectedCatalogDigest = cat.CatalogDigest
	p.cfg.AuthorizationMode = "service-token"
	p.cfg.MaxResponseBytes = 65536
	p.cfg.EnabledCapabilities = []string{"batch"}
	b, _ := typedCatalogJSON(cat)
	if p.acceptCatalog(b) == nil {
		t.Fatal("selected batch could invoke unselected child")
	}
	p.cfg.EnabledCapabilities = []string{"batch", "create", "delete", "update"}
	if err := p.acceptCatalog(b); err != nil {
		t.Fatal("complete selected batch rejected", err)
	}
	if !bytes.Equal(mustTypedJSON(t, p.active), mustTypedJSON(t, cat)) {
		t.Fatal("batch subset changed full catalog")
	}
}

// Stage has no runtime PEP/lease envelope. Preserve its actual typed capabilities,
// contract digests and full catalog digest when adding that runtime envelope.
func TestEnabledCapabilitiesNativeStage36(t *testing.T) {
	path := os.Getenv("EXPOSURE_NATIVE_PARTITION_CATALOG")
	if path == "" {
		t.Skip("set owner-exported actual native Stage36 catalog")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stage struct {
		SchemaVersion            uint64       `json:"schemaVersion"`
		Generation               uint64       `json:"generation"`
		ExpectedLatestGeneration uint64       `json:"expectedLatestGeneration"`
		CatalogDigest            string       `json:"catalogDigest"`
		Capabilities             []capability `json:"capabilities"`
	}
	if err := strictJSON(raw, &stage); err != nil {
		t.Fatal(err)
	}
	if len(stage.Capabilities) != 36 || shaBytes(raw) != "sha256:7c74b6111b932a999a203a0502edb4ee220c0370271e515a92cffdcdfbe27ed7" {
		t.Fatal("not the actual owner-exported native Stage36")
	}
	cat := &catalog{SchemaVersion: stage.SchemaVersion, Generation: stage.Generation, ProviderID: "patch-data", PepClientID: "patch-data-pep", CatalogDigest: stage.CatalogDigest, Capabilities: stage.Capabilities, AuthorizationMode: "user", PepPolicyRevision: 1, IssuedAt: time.Now().UTC().Format(time.RFC3339), ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}
	if cat.CatalogDigest != "sha256:f04a6b06ea65c637b7c42cec36f62efe09b51e8cac3f0697eed5d941dea1e94f" || catalogDigest(cat) != cat.CatalogDigest {
		t.Fatal("native complete catalog digest differs")
	}
	rootIDs := make([]string, 0, 35)
	for _, cap := range cat.Capabilities {
		if cap.CapabilityID != "directory.membership-selection" {
			rootIDs = append(rootIDs, cap.CapabilityID)
		}
	}
	encoded := mustTypedJSON(t, cat)
	for _, mode := range []string{"service-token", "trusted-identity"} {
		p := &Proxy{}
		p.cfg.ProviderID, p.cfg.PepClientID = cat.ProviderID, cat.PepClientID
		p.cfg.CredentialMode, p.cfg.AuthorizationMode = "verified", mode
		p.cfg.MaxResponseBytes = 16 << 20
		p.cfg.ExpectedCatalogDigest = cat.CatalogDigest
		p.cfg.EnabledCapabilities = rootIDs
		if mode == "service-token" {
			p.cfg.UpstreamToken = "synthetic-master"
			p.cfg.ForwardedAuthorizationHeader = "X-Original-Credential"
			p.cfg.ForwardedAuthorizationCapabilities = []string{"users.list", "users.view"}
		} else {
			p.cfg.EnabledCapabilities = []string{"directory.membership-selection"}
			p.cfg.UpstreamToken, p.cfg.UpstreamTokenHeader = "synthetic-app-key", "X-Grant-App-Auth-Key"
		}
		if err := p.cfg.ValidateUpstreamAuthorization(); err != nil {
			t.Fatal(mode, err)
		}
		if err := p.acceptCatalog(encoded); err != nil {
			t.Fatal("actual native Stage36 admission", mode, err)
		}
		if len(p.routes) != len(p.cfg.EnabledCapabilities) || !bytes.Equal(encoded, mustTypedJSON(t, p.active)) {
			t.Fatal("actual native Stage36 catalog changed during partition")
		}
		t.Logf("nativeStageSHA256=%s provider=%s fullCatalog=%s mode=%s indexed=%d full=%d", shaBytes(raw), cat.ProviderID, p.active.CatalogDigest, mode, len(p.routes), len(p.active.Capabilities))
	}
}
