package capability

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestVerifiedDirectoryHTTPTransports(t *testing.T) {
	for _, transport := range []string{"service-token", "trusted-identity"} {
		for _, mode := range []string{"allow", "forged", "spoof", "technical spoof", "connection alias", "raw mismatch", "subject receipt", "credential receipt", "query receipt", "body receipt", "catalog receipt", "nonce receipt", "wrong catalog", "expired catalog", "disallowed email filter", "disallowed email sort", "redirect"} {
			t.Run(transport+"/"+mode, func(t *testing.T) {
				now := time.Now().Unix()
				claims, _ := json.Marshal(map[string]any{"sub": "user-one", "iss": "https://ordinary.example", "exp": now + 120})
				token := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims) + ".checked-online"
				original := "Bearer " + token
				onlineCalls, decisions, upstreams, redirects := 0, 0, 0, 0
				verifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					onlineCalls++
					if r.Header.Get("Authorization") != original {
						w.WriteHeader(401)
						return
					}
					_, _ = io.WriteString(w, `{"sub":"user-one"}`)
				}))
				defer verifier.Close()
				profile := credentialProfile{Algorithm: "HS256", HeaderType: "JWT", SubjectClaim: "sub", SubjectPrefix: "ordinary/", Claims: map[string]string{"iss": "https://ordinary.example"}, OnlineMode: "bearer-json", OnlineURL: verifier.URL, AuthorizationScheme: "Bearer", ResponseSubjectPointer: "/sub"}
				cfg := verifierConfig(t, []credentialProfile{profile})
				cfg.AuthorizationMode = transport
				cfg.UpstreamToken = "synthetic-provider-token"
				cap := visibilityCapability()
				cap.Request.Authorization = transport
				body := ""
				if transport == "service-token" {
					cfg.ForwardedAuthorizationHeader = "X-Original-Credential"
					cfg.ForwardedAuthorizationCapabilities = []string{cap.CapabilityID}
				}
				if transport == "trusted-identity" {
					cfg.UpstreamTokenHeader = "X-Grant-App-Auth-Key"
					cap.Method = "POST"
					cap.PathTemplate = "/api/v2/providers/directory/authz/membership-selection"
					cap.Request.Body = "json"
					cap.Request.MaxBytes = 2048
					cap.Request.ForwardHeaders = []string{"content-type"}
					cap.ResponseProjection = nil
					body = `{"action":"existing.users.list","resource":{"provider":"directory","type":"users","id":"all"},"scope":"full","subjectIds":[]}`
				}
				cap.ContractDigest = capabilityDigest(cap)
				cat := organizationPolicyCatalog(cap)
				cat.AuthorizationMode = "user"
				cat.PepPolicyRevision = 1
				cat.CatalogDigest = catalogDigest(cat)
				cfg.ProviderID = cat.ProviderID
				cfg.PepClientID = cat.PepClientID
				cfg.ExpectedCatalogDigest = cat.CatalogDigest
				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirects++; w.WriteHeader(200) }))
				defer target.Close()
				backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					upstreams++
					if r.Method != cap.Method || r.URL.Path != cap.PathTemplate {
						t.Error("wrong native route")
					}
					raw, _ := io.ReadAll(r.Body)
					if string(raw) != body || r.URL.RawQuery != "" {
						t.Error("bound body/query changed")
					}
					if transport == "trusted-identity" {
						if r.Header.Get("Content-Type") != "application/json" {
							t.Error("native POST content type lost")
						}
						if r.Header.Get("Authorization") != "" || r.Header.Get("X-Grant-Gateway-Key") != cfg.TrustedGatewayKey || r.Header.Get("X-Grant-Subject") != "ordinary/user-one" || r.Header.Get("X-Grant-Client-ID") != "gateway" || r.Header.Get("X-Grant-App-Auth-Key") != "synthetic-provider-token" {
							t.Error("native POST lacks verified principal/app-key transport")
						}
					} else {
						if r.Header.Get("Authorization") != cfg.UpstreamToken || r.Header.Get("X-Grant-Gateway-Key") != "" || r.Header.Get("X-Grant-App-Auth-Key") != "" || r.Header.Get("X-Grant-Subject") != "" {
							t.Error("facade credential or actor leakage")
						}
						if r.Header.Get(cfg.ForwardedAuthorizationHeader) != original {
							t.Error("original facade credential forwarding invalid")
						}
					}
					if mode == "redirect" {
						w.Header().Set("Location", target.URL)
						w.WriteHeader(302)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					if transport == "trusted-identity" {
						_, _ = io.WriteString(w, `{"subjectIds":[],"memberships":{}}`)
						return
					}
					_, _ = io.WriteString(w, `{"id":"legacy-public-id","contact":"self-visible","identity":{"subject":"ordinary/user-one"},"flags":{"public":false},"private":"hidden"}`)
				}))
				defer backend.Close()
				cfg.Origin = backend.URL
				allow := true
				grant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasPrefix(r.URL.Path, "/api/v2/http-capabilities/catalog/") {
						_ = json.NewEncoder(w).Encode(cat)
						return
					}
					decisions++
					var in map[string]any
					_ = json.NewDecoder(r.Body).Decode(&in)
					if r.Header.Get("Authorization") != "" || r.Header.Get("X-Grant-Subject") != "ordinary/user-one" || in["providerCredentialDigest"] != credentialDigest(original) || in["bodyDigest"] != shaText(body) {
						t.Error("original receipt binding not preserved")
					}
					rec := httptest.NewRecorder()
					echoDecisionMap(t, &allow, in, "self", *cap.ActionID)(rec, r)
					var out map[string]any
					_ = json.Unmarshal(rec.Body.Bytes(), &out)
					out["wireVersion"] = 2
					out["pepPolicyRevision"] = 1
					field := map[string]string{"subject receipt": "providerSubject", "credential receipt": "providerCredentialDigest", "query receipt": "canonicalQueryDigest", "body receipt": "bodyDigest", "catalog receipt": "catalogDigest", "nonce receipt": "requestBinding"}[mode]
					if field != "" {
						out[field] = "tampered"
					}
					_ = json.NewEncoder(w).Encode(out)
				}))
				defer grant.Close()
				client := grant.Client()
				p, err := New(cfg, grant.URL, client, 1)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "wrong catalog" {
					p.cfg.ExpectedCatalogDigest = shaText("wrong")
				}
				if mode == "expired catalog" {
					cat.ExpiresAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
				}
				err = p.Refresh(context.Background())
				if mode == "wrong catalog" || mode == "expired catalog" {
					if err == nil || p.Ready() {
						t.Fatal("invalid catalog admitted")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				requestAuth := original
				if mode == "forged" {
					requestAuth += "-forged"
				}
				if mode == "raw mismatch" {
					requestAuth = token
				}
				path := cap.PathTemplate
				if mode == "disallowed email filter" {
					path += "?filter=email%3Dsynthetic%40example.test"
				}
				if mode == "disallowed email sort" {
					path += "?sort=email"
				}
				r := httptest.NewRequest(cap.Method, path, strings.NewReader(body))
				r.Header.Set("Authorization", requestAuth)
				if body != "" {
					r.Header.Set("Content-Type", "application/json")
				}
				if mode == "spoof" {
					r.Header.Set("x-gRaNt-sUbJeCt", "service-account")
				}
				if mode == "technical spoof" {
					header := cfg.UpstreamTokenHeader
					if header == "" {
						header = cfg.ForwardedAuthorizationHeader
					}
					r.Header.Set(header, "caller-value")
				}
				if mode == "connection alias" {
					header := cfg.UpstreamTokenHeader
					if header == "" {
						header = cfg.ForwardedAuthorizationHeader
					}
					r.Header.Set("Connection", strings.ToLower(header))
				}
				w := httptest.NewRecorder()
				p.Handler().ServeHTTP(w, r)
				if mode == "allow" {
					if w.Code != 200 || decisions != 1 || upstreams != 1 {
						t.Fatalf("status=%d online=%d decisions=%d backend=%d", w.Code, onlineCalls, decisions, upstreams)
					}
					if transport != "trusted-identity" && w.Body.String() != `{"contact":"self-visible","id":"legacy-public-id"}` {
						t.Fatal("visibility/projection failed")
					}
				} else if w.Code < 400 || (mode != "redirect" && upstreams != 0) {
					t.Fatalf("invalid request forwarded: status=%d backend=%d", w.Code, upstreams)
				}
				if redirects != 0 {
					t.Fatal("private credentials followed redirect")
				}
				if strings.Contains(w.Body.String(), cfg.UpstreamToken) || strings.Contains(w.Body.String(), token) {
					t.Fatal("credential response leak")
				}
			})
		}
	}
}

func TestFieldVisibilityRequiresVerifiedCredentials(t *testing.T) {
	for _, mode := range []string{"trusted", "goauthy", "rauthy"} {
		c := visibilityCapability()
		c.ContractDigest = capabilityDigest(c)
		cat := organizationPolicyCatalog(c)
		p := &Proxy{}
		p.cfg.CredentialMode = mode
		p.cfg.AuthorizationMode = "service-token"
		p.cfg.ProviderID = cat.ProviderID
		p.cfg.PepClientID = cat.PepClientID
		p.cfg.ExpectedCatalogDigest = cat.CatalogDigest
		p.cfg.MaxResponseBytes = 65536
		if p.validateCatalog(cat) == nil {
			t.Fatal("unverified dynamic policy admitted", mode)
		}
	}
}
