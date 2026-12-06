package capability

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// The producer file must come from Grant's compiled DTO/digest test, not a copied JSON literal.
func TestGrantCompiledFieldVisibilityInterop(t *testing.T) {
	paths := os.Getenv("EXPOSURE_GRANT_FIELD_VISIBILITY_FIXTURES")
	if paths == "" {
		t.Skip("set producer-owned compiled Grant catalog fixture paths")
	}
	for _, path := range strings.Split(paths, string(os.PathListSeparator)) {
		t.Run(path, func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var cat catalog
			if len(raw) > 2<<20 || strictJSON(raw, &cat) != nil || len(cat.Capabilities) != 1 {
				t.Fatal("invalid compiled producer catalog")
			}
			c := cat.Capabilities[0]
			if c.ResponseProjection == nil || len(c.ResponseProjection.FieldVisibility) != 1 || c.ResponseProjection.QueryParameter != "fields" || c.ResponseProjection.ListItemsPointer == nil || *c.ResponseProjection.ListItemsPointer != "/items" || c.Resource == nil || c.Resource.ID.Kind != "constant" {
				t.Fatal("producer fixture must use agreed bounded synthetic list shape")
			}
			if capabilityDigest(c) != c.ContractDigest || catalogDigest(&cat) != cat.CatalogDigest {
				t.Fatal("actual producer contract/catalog digest mismatch")
			}
			var wire struct {
				Capabilities []json.RawMessage `json:"capabilities"`
			}
			if err := json.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			var members map[string]json.RawMessage
			if err := json.Unmarshal(wire.Capabilities[0], &members); err != nil {
				t.Fatal(err)
			}
			projected, err := typedCatalogJSON(c.ResponseProjection)
			if err != nil || !bytes.Equal(projected, bytes.TrimSpace(members["responseProjection"])) {
				t.Fatal("compiled typed responseProjection wire order differs")
			}
			encoded, err := typedCatalogJSON(c)
			if err != nil || !bytes.Equal(encoded, bytes.TrimSpace(wire.Capabilities[0])) {
				t.Fatal("compiled typed capability wire differs")
			}
			t.Logf("producer=%s bytesSHA256=%s contract=%s catalog=%s projectionSHA256=%s", path, shaBytes(raw), c.ContractDigest, cat.CatalogDigest, shaBytes(projected))

			for _, mode := range []string{"allow", "receipt-contract-tamper"} {
				t.Run(mode, func(t *testing.T) {
					claims, _ := json.Marshal(map[string]any{"sub": "user-one", "iss": "https://ordinary.example", "exp": time.Now().Unix() + 120})
					auth := "Bearer " + base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims) + ".online-checked"
					verifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Header.Get("Authorization") != auth {
							w.WriteHeader(401)
							return
						}
						_, _ = io.WriteString(w, `{"sub":"user-one"}`)
					}))
					defer verifier.Close()
					profile := credentialProfile{Algorithm: "HS256", HeaderType: "JWT", SubjectClaim: "sub", SubjectPrefix: "ordinary/", Claims: map[string]string{"iss": "https://ordinary.example"}, OnlineMode: "bearer-json", OnlineURL: verifier.URL, AuthorizationScheme: "Bearer", ResponseSubjectPointer: "/sub"}
					cfg := verifierConfig(t, []credentialProfile{profile})
					calls, decisions := 0, 0
					backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls++
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"items":[{"id":"one","contact":"self","identity":{"subject":"ordinary/user-one"},"flags":{"public":false}},{"id":"two","contact":"hidden","identity":{"subject":"ordinary/other"},"flags":{"public":false}},{"id":"three","contact":"public","identity":{"subject":"viewer/user-one"},"flags":{"public":true}}],"total":3}`)
					}))
					defer backend.Close()
					allow := true
					grant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Method == http.MethodGet {
							_, _ = w.Write(raw)
							return
						}
						decisions++
						var in map[string]any
						if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
							t.Error(err)
							w.WriteHeader(500)
							return
						}
						if in["contractDigest"] != c.ContractDigest || in["catalogDigest"] != cat.CatalogDigest || in["providerCredentialDigest"] != credentialDigest(auth) || r.Header.Get("X-Grant-Subject") != "ordinary/user-one" {
							t.Error("receipt not bound to producer metadata and verified subject")
						}
						rec := httptest.NewRecorder()
						echoDecisionMap(t, &allow, in, c.Resource.ID.Value, *c.ActionID)(rec, r)
						var receipt map[string]any
						if err := json.Unmarshal(rec.Body.Bytes(), &receipt); err != nil {
							t.Error(err)
							w.WriteHeader(500)
							return
						}
						if cat.PepPolicyRevision > 0 {
							receipt["wireVersion"] = 2
							receipt["pepPolicyRevision"] = cat.PepPolicyRevision
						}
						if mode != "allow" {
							receipt["contractDigest"] = shaText("different-visibility-contract")
						}
						_ = json.NewEncoder(w).Encode(receipt)
					}))
					defer grant.Close()
					cfg.Origin = backend.URL
					cfg.ProviderID = cat.ProviderID
					cfg.PepClientID = cat.PepClientID
					cfg.ExpectedCatalogDigest = cat.CatalogDigest
					p, err := New(cfg, grant.URL, grant.Client(), 1)
					if err != nil {
						t.Fatal(err)
					}
					// Consume original producer bytes through the real immutable catalog admission path.
					if err := p.acceptCatalog(raw); err != nil {
						t.Fatal("compiled producer catalog admission", err)
					}
					changed := cat
					changed.Capabilities = append([]capability(nil), cat.Capabilities...)
					projection := *c.ResponseProjection
					projection.FieldVisibility = append([]fieldVisibilityPolicy(nil), projection.FieldVisibility...)
					projection.FieldVisibility[0].PublicField = "other.public"
					changed.Capabilities[0].ResponseProjection = &projection
					tampered, err := typedCatalogJSON(changed)
					if err != nil {
						t.Fatal(err)
					}
					if err := p.acceptCatalog(tampered); err == nil {
						t.Fatal("changed visibility admitted under producer digests")
					}
					request := httptest.NewRequest(c.Method, c.PathTemplate+"?fields=contact%2C+id", nil)
					request.Header.Set("Authorization", auth)
					if c.OrganizationContext != "optional" && c.OrganizationContext != "resolved" {
						request.Header.Set("X-Organization-ID", "synthetic-org")
					}
					rec := httptest.NewRecorder()
					p.Handler().ServeHTTP(rec, request)
					if mode == "allow" {
						if rec.Code != 200 || calls != 1 || decisions != 1 || rec.Body.String() != `{"items":[{"contact":"self","id":"one"},{"id":"two"},{"contact":"public","id":"three"}],"total":3}` {
							t.Fatalf("producer policy consumption status=%d backend=%d decisions=%d", rec.Code, calls, decisions)
						}
					} else if rec.Code != 502 || calls != 0 || decisions != 1 {
						t.Fatalf("producer contract receipt tamper status=%d backend=%d decisions=%d", rec.Code, calls, decisions)
					}
					t.Logf("producerCatalog=%s receiptContract=%s mode=%s status=%d backendCalls=%d", cat.CatalogDigest, c.ContractDigest, mode, rec.Code, calls)
				})
			}
		})
	}
}
