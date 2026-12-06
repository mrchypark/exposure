package capability

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
)

func TestForwardedAuthorizationMixedCatalog(t *testing.T) {
	const header = "X-Original-Credential"
	for _, scheme := range []string{"Bearer", "raw-jwt"} {
		t.Run(scheme, func(t *testing.T) {
			claims, _ := json.Marshal(map[string]any{"sub": "user-one", "iss": "https://ordinary.example", "exp": time.Now().Unix() + 120, "padding": strings.Repeat("p", 768)})
			token := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims) + ".online-checked"
			original := token
			if scheme == "Bearer" {
				original = "Bearer " + token
			}
			verifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+token {
					w.WriteHeader(401)
					return
				}
				_, _ = io.WriteString(w, `{"sub":"user-one"}`)
			}))
			defer verifier.Close()
			profile := credentialProfile{Algorithm: "HS256", HeaderType: "JWT", SubjectClaim: "sub", SubjectPrefix: "ordinary/", Claims: map[string]string{"iss": "https://ordinary.example"}, OnlineMode: "bearer-json", OnlineURL: verifier.URL, AuthorizationScheme: "Bearer", ResponseSubjectPointer: "/sub", InputAuthorizationSchemes: []string{"Bearer", "raw-jwt"}}
			directory := visibilityCapability()
			directory.PathTemplate = "/directory"
			native := organizationPolicyCapability("optional")
			native.CapabilityID = "native.read"
			native.Method = "GET"
			native.PathTemplate = "/native"
			native.Request.Authorization = "service-token"
			root := ""
			native.ResponseProjection = &responseProjectionPolicy{RecordPointer: &root, Fields: []string{"id", "name"}}
			mutation := native
			mutation.CapabilityID = "native.update"
			mutation.Method = "PATCH"
			mutation.Request.Body = "json"
			mutation.Request.MaxBytes = 1024
			mutation.ResponseProjection = nil
			composition := native
			composition.CapabilityID = "native.compose"
			composition.PathTemplate = "/compose"
			maskedOnly := directory
			maskedOnly.CapabilityID = "directory.masked-only"
			maskedOnly.PathTemplate = "/masked-only"
			caps := []capability{directory, native, mutation, composition, maskedOnly}
			actions := map[string]string{}
			for i := range caps {
				action := caps[i].CapabilityID + ".action"
				caps[i].ActionID = &action
				actions[caps[i].CapabilityID] = action
				caps[i].Request.ForwardHeaders = []string{"content-type"}
				caps[i].Response.ForwardHeaders = []string{"content-type"}
				caps[i].ContractDigest = capabilityDigest(caps[i])
			}
			cat := organizationPolicyCatalog(caps[0])
			cat.Capabilities = caps
			cat.AuthorizationMode = "user"
			cat.PepPolicyRevision = 1
			cat.CatalogDigest = catalogDigest(cat)
			var backendCalls, decisions, redirectCalls atomic.Int32
			var redirect, tamper atomic.Bool
			redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirectCalls.Add(1); w.WriteHeader(200) }))
			defer redirectTarget.Close()
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				backendCalls.Add(1)
				if r.Header.Get("Authorization") != "synthetic-master" {
					t.Error("native provider authentication replaced")
				}
				for _, name := range []string{"X-Grant-Gateway-Key", "X-Grant-Subject", "X-Grant-App-Auth-Key", "X-Authz-Scope"} {
					if r.Header.Get(name) != "" {
						t.Error("unexpected backend context", name)
					}
				}
				if r.URL.Path == "/directory" || r.URL.Path == "/masked-only" {
					want := ""
					if r.URL.Path == "/directory" {
						want = original
					}
					if r.Method != "GET" || r.Header.Get(header) != want {
						t.Error("facade lost exact receipt-checked original credential")
					}
					if redirect.Load() {
						w.Header().Set("Location", redirectTarget.URL)
						w.WriteHeader(302)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set(header, original)
					_, _ = io.WriteString(w, `{"id":"public-id","contact":"self","flags":{"public":false},"identity":{"subject":"ordinary/user-one"}}`)
					return
				}
				if r.URL.Path == "/compose" {
					if r.Method != "GET" || r.Header.Get(header) != original {
						t.Error("declared static composition lost original credential")
					}
				} else if r.URL.Path != "/native" || len(r.Header.Values(header)) != 0 {
					t.Error("original credential leaked to unrelated native route")
				}
				raw, _ := io.ReadAll(r.Body)
				if r.Method == "PATCH" {
					if string(raw) != `{"name":"changed"}` || r.Header.Get("Content-Type") != "application/json" {
						t.Error("native mutation body changed")
					}
				} else if r.Method != "GET" || len(raw) != 0 {
					t.Error("native read changed")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set(header, "backend-echo")
				_, _ = io.WriteString(w, `{"id":"native-id","name":"native","private":"native-only"}`)
			}))
			defer backend.Close()
			allow := true
			grant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					_ = json.NewEncoder(w).Encode(cat)
					return
				}
				decisions.Add(1)
				var in map[string]any
				if json.NewDecoder(r.Body).Decode(&in) != nil {
					t.Error("invalid decision request")
					w.WriteHeader(500)
					return
				}
				if r.Header.Get("X-Grant-Subject") != "ordinary/user-one" || in["providerCredentialDigest"] != credentialDigest(original) {
					t.Error("original verified actor binding lost")
				}
				expectedBody := ""
				if in["method"] == "PATCH" {
					expectedBody = `{"name":"changed"}`
				}
				if in["bodyDigest"] != shaText(expectedBody) {
					t.Error("native body receipt not preserved")
				}
				rec := httptest.NewRecorder()
				echoDecisionMap(t, &allow, in, in["resourceId"].(string), actions[in["capabilityId"].(string)])(rec, r)
				var out map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &out)
				out["wireVersion"] = 2
				out["pepPolicyRevision"] = 1
				if tamper.Load() {
					out["providerCredentialDigest"] = shaText("wrong-credential")
				}
				_ = json.NewEncoder(w).Encode(out)
			}))
			defer grant.Close()
			cfg := verifierConfig(t, []credentialProfile{profile})
			cfg.ForwardedAuthorizationHeader = header
			cfg.ForwardedAuthorizationCapabilities = []string{directory.CapabilityID, composition.CapabilityID}
			cfg.Origin = backend.URL
			cfg.ProviderID = cat.ProviderID
			cfg.PepClientID = cat.PepClientID
			cfg.ExpectedCatalogDigest = cat.CatalogDigest
			p, err := New(cfg, grant.URL, grant.Client(), 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Refresh(context.Background()); err != nil {
				t.Fatal("mixed facade/read/mutation catalog rejected", err)
			}
			request := func(method, path, body string, mutate func(*http.Request)) *httptest.ResponseRecorder {
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				r.Header.Set("Authorization", original)
				if body != "" {
					r.Header.Set("Content-Type", "application/json")
				}
				if mutate != nil {
					mutate(r)
				}
				rec := httptest.NewRecorder()
				p.Handler().ServeHTTP(rec, r)
				if len(rec.Header().Values(header)) != 0 {
					t.Fatal("original credential response header leaked")
				}
				return rec
			}
			for _, tc := range []struct{ method, path, body, want string }{
				{"GET", "/directory", "", `{"contact":"self","id":"public-id"}`},
				{"GET", "/native", "", `{"id":"native-id","name":"native"}`},
				{"PATCH", "/native", `{"name":"changed"}`, `{"id":"native-id","name":"native","private":"native-only"}`},
				{"GET", "/compose", "", `{"id":"native-id","name":"native"}`},
				{"GET", "/masked-only", "", `{"contact":"self","id":"public-id"}`},
			} {
				rec := request(tc.method, tc.path, tc.body, nil)
				if rec.Code != 200 || rec.Body.String() != tc.want {
					t.Fatalf("mixed catalog %s %s status=%d", tc.method, tc.path, rec.Code)
				}
			}
			if backendCalls.Load() != 5 || decisions.Load() != 5 {
				t.Fatal("mixed routes did not share one admitted proxy")
			}
			for _, proof := range []*projectionReceipt{nil, {verifiedSubject: "ordinary/user-one", originalAuth: "different-original"}} {
				r := httptest.NewRequest("GET", "/directory", nil)
				r.Header.Set("Authorization", original)
				if proof != nil {
					r = r.WithContext(context.WithValue(r.Context(), projectionReceiptKey{}, proof))
				}
				forwarded := http.Header{}
				forwarded.Set(header, "untrusted")
				rec := httptest.NewRecorder()
				p.forward(rec, r, caps[0], "", forwarded, nil)
				if rec.Code != 502 || backendCalls.Load() != 5 {
					t.Fatal("missing/mismatched original receipt proof dispatched")
				}
			}
			for _, path := range []string{"/directory", "/native"} {
				for _, mutate := range []func(*http.Request){
					func(r *http.Request) { r.Header.Set(strings.ToLower(header), "forged") },
					func(r *http.Request) { r.Header.Add(header, "one"); r.Header.Add(header, "two") },
					func(r *http.Request) { r.Header.Set("Connection", strings.ToLower(header)) },
					func(r *http.Request) { r.Header.Set("Authorization", original+"-forged") },
				} {
					before := backendCalls.Load()
					decisionBefore := decisions.Load()
					rec := request("GET", path, "", mutate)
					if rec.Code < 400 || backendCalls.Load() != before || decisions.Load() != decisionBefore {
						t.Fatal("spoof reached decision/backend")
					}
				}
			}
			tamper.Store(true)
			rec := request("GET", "/directory", "", nil)
			if rec.Code != 502 || backendCalls.Load() != 5 {
				t.Fatal("receipt mismatch forwarded original credential")
			}
			tamper.Store(false)
			redirect.Store(true)
			rec = request("GET", "/directory", "", nil)
			if rec.Code != 502 || redirectCalls.Load() != 0 || backendCalls.Load() != 6 {
				t.Fatal("original credential followed redirect")
			}
			p.cfg.ForwardedAuthorizationHeader = ""
			p.cfg.ForwardedAuthorizationCapabilities = nil
			rec = request("GET", "/native", "", func(r *http.Request) { r.Header.Set(header, "caller-value") })
			if rec.Code != 200 || backendCalls.Load() != 7 {
				t.Fatal("disabled transport changed safe native header filtering")
			}
			t.Logf("startup-selected dynamic/static GETs forward exact original; unselected GETs/PATCH do not; no custom catalog headers; input=%s; spoof/receipt/redirect/no-config PASS", scheme)
		})
	}
}

func TestForwardedAuthorizationCatalogBindings(t *testing.T) {
	for _, tc := range []struct {
		name   string
		id     string
		change func(*capability)
	}{
		{name: "unknown", id: "unknown"},
		{name: "case-alias", id: "ENROLL"},
		{name: "disabled", change: func(c *capability) { c.Enabled = false }},
		{name: "non-GET", change: func(c *capability) { c.Method = "PATCH" }},
		{name: "no-projection", change: func(c *capability) { c.ResponseProjection = nil }},
		{name: "public", change: func(c *capability) { c.AccessMode = "public_authn" }},
		{name: "wrong-upstream", change: func(c *capability) { c.Request.Authorization = "trusted-identity" }},
		{name: "duplicate-ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := visibilityCapability()
			id := c.CapabilityID
			if tc.id != "" {
				id = tc.id
			}
			if tc.change != nil {
				tc.change(&c)
			}
			c.ContractDigest = capabilityDigest(c)
			cat := organizationPolicyCatalog(c)
			if tc.name == "duplicate-ID" {
				other := c
				other.PathTemplate = "/other"
				other.ContractDigest = capabilityDigest(other)
				cat.Capabilities = append(cat.Capabilities, other)
				cat.CatalogDigest = catalogDigest(cat)
			}
			p := &Proxy{cfg: config.ProxyConfig{CredentialMode: "verified", AuthorizationMode: "service-token", ForwardedAuthorizationHeader: "X-Original-Credential", ForwardedAuthorizationCapabilities: []string{id}, ProviderID: cat.ProviderID, PepClientID: cat.PepClientID, ExpectedCatalogDigest: cat.CatalogDigest, MaxResponseBytes: 65536}}
			raw, err := json.Marshal(cat)
			if err != nil {
				t.Fatal(err)
			}
			if p.acceptCatalog(raw) == nil || p.Ready() {
				t.Fatal("invalid startup capability binding admitted")
			}
		})
	}
}
