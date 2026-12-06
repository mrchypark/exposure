package capability

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
)

func signedCredential(t *testing.T, key ed25519.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	unsigned := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(unsigned)))
}
func verifierConfig(t *testing.T, profiles []credentialProfile) config.ProxyConfig {
	t.Helper()
	file := filepath.Join(t.TempDir(), "profiles.json")
	b, _ := json.Marshal(profiles)
	if e := os.WriteFile(file, b, 0600); e != nil {
		t.Fatal(e)
	}
	return config.ProxyConfig{CredentialMode: "verified", CredentialVerifiersFile: file, TrustedGatewayKey: strings.Repeat("g", 32), TrustedClientID: "gateway", AuthorizationMode: "service-token", UpstreamToken: "synthetic-master", Origin: "http://127.0.0.1:1", MaxRequestBytes: 65536, MaxResponseBytes: 65536}
}
func TestVerifiedJWTSignatureOnlineAndClaimBoundaries(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	for _, mode := range []string{"valid", "wrong-issuer", "wrong-audience", "extra-audience", "wrong-client", "id-token", "dpop", "expired", "future", "bad-signature", "wrong-alg", "duplicate-claim", "revoked", "online-subject", "online-client", "online-audience", "online-expiry", "online-scope", "redirect", "jwks-duplicate", "spoof-subject", "spoof-scope", "cookie", "duplicate-auth", "raw-input-rejected"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now().Unix()
			claims := map[string]any{"iss": "https://issuer.example", "sub": "user-one", "aud": []string{"client", "resource"}, "azp": "client", "typ": "Bearer", "scope": "openid data", "exp": now + 120, "iat": now - 1}
			header := map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": "one"}
			onlineCalls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/jwks" {
					jwk := map[string]string{"kid": "one", "kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub)}
					keys := []any{jwk}
					if mode == "jwks-duplicate" {
						keys = append(keys, jwk)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
					return
				}
				onlineCalls++
				user, secret, ok := r.BasicAuth()
				if !ok || user != "client" || secret != "synthetic-confidential" {
					t.Error("missing confidential authentication")
				}
				_ = r.ParseForm()
				if r.Form.Get("token_type_hint") != "access_token" || r.Form.Get("token") == "" {
					t.Error("invalid introspection request")
				}
				out := map[string]any{"active": true, "sub": "user-one", "client_id": "client", "aud": []string{"resource"}, "exp": now + 120, "scope": "data openid"}
				switch mode {
				case "revoked":
					out["active"] = false
				case "online-subject":
					out["sub"] = "other"
				case "online-client":
					out["client_id"] = "other"
				case "online-audience":
					out["aud"] = []string{"client"}
				case "online-expiry":
					out["exp"] = now + 119
				case "online-scope":
					out["scope"] = "openid"
				case "redirect":
					w.Header().Set("Location", "/other")
					w.WriteHeader(302)
					return
				}
				_ = json.NewEncoder(w).Encode(out)
			}))
			defer server.Close()
			secretFile := filepath.Join(t.TempDir(), "secret")
			_ = os.WriteFile(secretFile, []byte("synthetic-confidential"), 0600)
			profile := credentialProfile{Algorithm: "EdDSA", HeaderType: "JWT", SubjectClaim: "sub", SubjectPrefix: "issuer/", Claims: map[string]string{"iss": "https://issuer.example", "azp": "client", "typ": "Bearer"}, Audiences: []string{"client", "resource"}, OnlineAudiences: []string{"resource"}, RequiredScopes: []string{"openid"}, JWKSURL: server.URL + "/jwks", OnlineMode: "introspection", OnlineURL: server.URL + "/introspect", ClientID: "client", ClientSecretFile: secretFile}
			cfg := verifierConfig(t, []credentialProfile{profile})
			p, e := New(cfg, "", server.Client(), 1)
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "wrong-issuer":
				claims["iss"] = "https://attacker.example"
			case "wrong-audience":
				claims["aud"] = []string{"client", "other"}
			case "extra-audience":
				claims["aud"] = []string{"client", "resource", "other"}
			case "wrong-client":
				claims["azp"] = "other"
			case "id-token":
				delete(claims, "typ")
			case "dpop":
				claims["typ"] = "DPoP"
			case "expired":
				claims["exp"] = now - 1
			case "future":
				claims["nbf"] = now + 30
			case "wrong-alg":
				header["alg"] = "none"
			}
			token := signedCredential(t, key, header, claims)
			if mode == "bad-signature" {
				parts := strings.Split(token, ".")
				sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
				sig[0] ^= 1
				token = parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
			}
			if mode == "duplicate-claim" {
				parts := strings.Split(token, ".")
				parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"one","sub":"two"}`))
				token = strings.Join(parts, ".")
			}
			r := httptest.NewRequest("GET", "/items", nil)
			r.Header.Set("Authorization", "Bearer "+token)
			if mode == "raw-input-rejected" {
				r.Header.Set("Authorization", token)
			}
			switch mode {
			case "spoof-subject":
				r.Header.Set("X-Grant-Subject", "attacker")
			case "spoof-scope":
				r.Header.Set("X-Authz-Scope", "{}")
			case "cookie":
				r.Header.Set("Cookie", "session=bad")
			case "duplicate-auth":
				r.Header.Add("Authorization", "Bearer other")
			}
			_, _, sub, aud, e := p.verifiedIdentity(context.Background(), r, true)
			if mode == "valid" {
				if e != nil || sub != "issuer/user-one" || aud != "gateway" || onlineCalls != 1 {
					t.Fatal("valid credential denied")
				}
			} else if e == nil {
				t.Fatal("invalid credential admitted")
			}
			if mode == "raw-input-rejected" && onlineCalls != 0 {
				t.Fatal("raw OIDC credential sent online without opt-in")
			}
		})
	}
}
func TestVerifiedBearerJSONAndAmbiguousProfiles(t *testing.T) {
	for _, mode := range []string{"valid", "revoked", "subject", "collection", "ambiguous"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
					t.Error("expected configured raw credential")
				}
				if mode == "revoked" {
					w.WriteHeader(401)
					return
				}
				id, col := "id0000000000001", "viewers"
				if mode == "subject" {
					id = "other"
				}
				if mode == "collection" {
					col = "admins"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"record": map[string]string{"id": id, "collectionId": col}, "token": "never-log-or-forward"})
			}))
			defer server.Close()
			profile := credentialProfile{Algorithm: "HS256", HeaderType: "JWT", SubjectClaim: "id", SubjectPrefix: "viewer/", Claims: map[string]string{"type": "auth", "collectionId": "viewers"}, OnlineMode: "bearer-json", OnlineURL: server.URL + "/refresh", AuthorizationScheme: "raw", ResponseSubjectPointer: "/record/id", ResponseEquals: map[string]string{"/record/collectionId": "viewers"}}
			profiles := []credentialProfile{profile}
			if mode == "ambiguous" {
				profiles = append(profiles, profile)
			}
			p, e := New(verifierConfig(t, profiles), "", server.Client(), 1)
			if e != nil {
				t.Fatal(e)
			}
			h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
			c, _ := json.Marshal(map[string]any{"id": "id0000000000001", "collectionId": "viewers", "type": "auth", "exp": time.Now().Unix() + 60})
			token := h + "." + base64.RawURLEncoding.EncodeToString(c) + ".signature-checked-by-online-verifier"
			r := httptest.NewRequest("GET", "/items", nil)
			r.Header.Set("Authorization", "Bearer "+token)
			_, _, sub, _, e := p.verifiedIdentity(context.Background(), r, true)
			if mode == "valid" {
				if e != nil || sub != "viewer/id0000000000001" {
					t.Fatal("valid online credential denied")
				}
			} else if e == nil {
				t.Fatal("invalid online credential admitted")
			}
			if mode == "ambiguous" && calls != 0 {
				t.Fatal("ambiguous token sent online")
			}
		})
	}
}

func TestVerifiedGatewayDecisionAndUpstreamCredentials(t *testing.T) {
	for _, upstreamMode := range []string{"service-token", "trusted-identity"} {
		for _, inputScheme := range []string{"Bearer", "raw-jwt"} {
			for _, mode := range []string{"allow", "revoke", "deny", "spoof", "forged", "expired", "wrong-collection", "split-audience", "aligned-audience", "receipt-audience"} {
				t.Run(upstreamMode+"/"+inputScheme+"/"+mode, func(t *testing.T) {
					gatewayClient := "gateway"
					if mode == "aligned-audience" {
						gatewayClient = "gateway-client"
					}
					active := true
					var expectedRemoteToken string
					onlineCalls, decisionCalls, upstreamCalls := 0, 0, 0
					verifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						onlineCalls++
						if !active || r.Header.Get("Authorization") != expectedRemoteToken {
							w.WriteHeader(401)
							return
						}
						_, _ = w.Write([]byte(`{"record":{"id":"user00000000001","collectionId":"auth-collection"}}`))
					}))
					defer verifier.Close()
					profile := credentialProfile{Algorithm: "HS256", HeaderType: "JWT", SubjectClaim: "id", SubjectPrefix: "auth/", Claims: map[string]string{"type": "auth", "collectionId": "auth-collection"}, OnlineMode: "bearer-json", OnlineURL: verifier.URL + "/refresh", AuthorizationScheme: "raw", ResponseSubjectPointer: "/record/id", ResponseEquals: map[string]string{"/record/collectionId": "auth-collection"}}
					profile.InputAuthorizationSchemes = []string{"Bearer", "raw-jwt"}
					claims, _ := json.Marshal(map[string]any{"id": "user00000000001", "collectionId": "auth-collection", "type": "auth", "exp": time.Now().Unix() + 120})
					token := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims) + ".online-signature"
					expectedRemoteToken = token
					if mode == "forged" {
						token = strings.ReplaceAll(token, ".online-signature", ".forged-signature")
					}
					if mode == "expired" || mode == "wrong-collection" {
						var badClaims map[string]any
						_ = json.Unmarshal(claims, &badClaims)
						if mode == "expired" {
							badClaims["exp"] = time.Now().Unix() - 1
						} else {
							badClaims["collectionId"] = "other-collection"
						}
						badPayload, _ := json.Marshal(badClaims)
						parts := strings.Split(token, ".")
						parts[1] = base64.RawURLEncoding.EncodeToString(badPayload)
						token = strings.Join(parts, ".")
					}
					originalAuth := token
					if inputScheme == "Bearer" {
						originalAuth = "Bearer " + token
					}
					cap := organizationPolicyCapability("optional")
					cap.Method = "GET"
					cap.Request.Authorization = upstreamMode
					cap.Request.ForwardHeaders = nil
					cap.ContractDigest = capabilityDigest(cap)
					cat := organizationPolicyCatalog(cap)
					cat.AuthorizationMode = "user"
					cat.PepPolicyRevision = 1
					cat.CatalogDigest = catalogDigest(cat)
					upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						upstreamCalls++
						if upstreamMode == "service-token" {
							if r.Header.Get("Authorization") != "synthetic-master" || r.Header.Get("X-Grant-Gateway-Key") != "" {
								t.Error("service credential substitution invalid")
							}
						} else {
							if r.Header.Get("Authorization") != "" || r.Header.Get("X-Grant-Gateway-Key") != strings.Repeat("g", 32) || r.Header.Get("X-Grant-Subject") != "auth/user00000000001" || r.Header.Get("X-Grant-Client-ID") != gatewayClient {
								t.Error("trusted identity forwarding invalid")
							}
						}
						_, _ = w.Write([]byte(`{"ok":true}`))
					}))
					defer upstream.Close()
					allow := mode != "deny"
					grant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if strings.HasPrefix(r.URL.Path, "/api/v2/http-capabilities/catalog/") {
							_ = json.NewEncoder(w).Encode(cat)
							return
						}
						decisionCalls++
						if r.Header.Get("Authorization") != "" || r.Header.Get("X-Grant-Subject") != "auth/user00000000001" || r.Header.Get("X-Grant-Client-ID") != gatewayClient {
							t.Error("raw credential or unverified identity sent to Grant")
						}
						var in map[string]any
						_ = json.NewDecoder(r.Body).Decode(&in)
						if in["providerCredentialDigest"] != credentialDigest(originalAuth) {
							t.Error("raw credential digest not bound")
						}
						rec := httptest.NewRecorder()
						echoDecisionMap(t, &allow, in, "self", *cap.ActionID)(rec, r)
						var out map[string]any
						_ = json.Unmarshal(rec.Body.Bytes(), &out)
						out["wireVersion"] = 2
						out["pepPolicyRevision"] = 1
						// Grant authenticates the gateway audience from this header, not the evidence JSON.
						out["providerAudience"] = r.Header.Get("X-Grant-Client-ID")
						if mode == "receipt-audience" {
							out["providerAudience"] = "unrelated-gateway"
						}
						_ = json.NewEncoder(w).Encode(out)
					}))
					defer grant.Close()
					cfg := verifierConfig(t, []credentialProfile{profile})
					cfg.TrustedAudience, cfg.TrustedClientID = gatewayClient, gatewayClient
					if mode == "split-audience" {
						cfg.TrustedAudience = "business-resource"
					}
					cfg.Origin = upstream.URL
					cfg.ProviderID = cat.ProviderID
					cfg.PepClientID = cat.PepClientID
					cfg.ExpectedCatalogDigest = cat.CatalogDigest
					cfg.AuthorizationMode = upstreamMode
					if upstreamMode == "trusted-identity" {
						cfg.UpstreamToken = ""
					}
					p, e := New(cfg, grant.URL, grant.Client(), 1)
					if mode == "split-audience" {
						if e == nil || e.Error() != "verified mode requires matching trusted audience and client ID" || onlineCalls != 0 || decisionCalls != 0 || upstreamCalls != 0 {
							t.Fatal("unsupported split audience reached runtime instead of failing startup")
						}
						return
					}
					if e != nil {
						t.Fatal(e)
					}
					if e = p.Refresh(context.Background()); e != nil {
						t.Fatal(e)
					}
					send := func() int {
						r := httptest.NewRequest("GET", cap.PathTemplate, nil)
						r.Header.Set("Authorization", originalAuth)
						if mode == "spoof" {
							r.Header.Set("X-Grant-Subject", "attacker")
						}
						w := httptest.NewRecorder()
						p.Handler().ServeHTTP(w, r)
						if w.Header().Get("Cache-Control") != "no-store" {
							t.Error("no-store missing")
						}
						if strings.Contains(w.Body.String(), "synthetic-master") || strings.Contains(w.Body.String(), token) {
							t.Error("credential leaked")
						}
						return w.Code
					}
					status := send()
					if mode == "allow" || mode == "revoke" || mode == "aligned-audience" {
						if status != 200 || decisionCalls != 1 || upstreamCalls != 1 {
							t.Fatalf("valid request status=%d decisions=%d upstream=%d", status, decisionCalls, upstreamCalls)
						}
					} else if status < 400 || upstreamCalls != 0 {
						t.Fatal("invalid request forwarded")
					}
					if mode == "receipt-audience" && (status != 502 || decisionCalls != 1 || onlineCalls != 1) {
						t.Fatal("gateway-derived receipt audience was not checked at the decision boundary")
					}
					if mode == "revoke" {
						active = false
						if send() != 401 || upstreamCalls != 1 || decisionCalls != 1 || onlineCalls != 2 {
							t.Fatal("revocation did not block before Grant/upstream")
						}
					}
				})
			}
		}
	}
}

func TestInputAuthorizationSchemeConfigurationClosed(t *testing.T) {
	profile := credentialProfile{Algorithm: "HS256", HeaderType: "JWT", SubjectClaim: "id", SubjectPrefix: "auth/", Claims: map[string]string{"type": "auth"}, OnlineMode: "bearer-json", OnlineURL: "http://127.0.0.1:1/verify", AuthorizationScheme: "raw", ResponseSubjectPointer: "/record/id"}
	cfg := verifierConfig(t, []credentialProfile{profile})
	original, e := os.ReadFile(cfg.CredentialVerifiersFile)
	if e != nil {
		t.Fatal(e)
	}
	for _, field := range []string{`"inputAuthorizationSchemes":null`, `"inputAuthorizationSchemes":[]`, `"inputAuthorizationSchemes":["Basic"]`, `"inputAuthorizationSchemes":["raw"]`, `"inputAuthorizationSchemes":["Bearer","Bearer"]`, `"inputAuthorizationSchemes":["Bearer"," raw-jwt"]`, `"InputAuthorizationSchemes":["raw-jwt"]`, `"inputAuthorizationSchemes":["Bearer"],"InputAuthorizationSchemes":["raw-jwt"]`} {
		raw := strings.Replace(string(original), "[{", "[{"+field+",", 1)
		if e = os.WriteFile(cfg.CredentialVerifiersFile, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = New(cfg, "", http.DefaultClient, 1); e == nil {
			t.Fatal("invalid/ambiguous ingress scheme configuration accepted")
		}
	}
}

func TestRawJWTIngressRequiresOptInAndRejectsAlternateFormats(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"record":{"id":"ordinary"}}`))
	}))
	defer server.Close()
	profile := credentialProfile{Algorithm: "HS256", HeaderType: "JWT", SubjectClaim: "id", SubjectPrefix: "auth/", Claims: map[string]string{"type": "auth"}, OnlineMode: "bearer-json", OnlineURL: server.URL, AuthorizationScheme: "raw", ResponseSubjectPointer: "/record/id"}
	claims, _ := json.Marshal(map[string]any{"id": "ordinary", "type": "auth", "exp": time.Now().Unix() + 60})
	token := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims) + ".online-signature"
	p, e := New(verifierConfig(t, []credentialProfile{profile}), "", server.Client(), 1)
	if e != nil {
		t.Fatal(e)
	}
	request := func(auth string) error {
		r := httptest.NewRequest("GET", "/items", nil)
		r.Header.Set("Authorization", auth)
		_, _, _, _, e := p.verifiedIdentity(context.Background(), r, true)
		return e
	}
	if request(token) == nil || calls != 0 {
		t.Fatal("raw ingress accepted without profile opt-in")
	}
	profile.InputAuthorizationSchemes = []string{"Bearer", "raw-jwt"}
	p, e = New(verifierConfig(t, []credentialProfile{profile}), "", server.Client(), 1)
	if e != nil {
		t.Fatal(e)
	}
	for _, auth := range []string{"Basic " + token, "Bearer  " + token, "Bearer\t" + token, " " + token, token + "\t", token + "\u00a0", "bearer " + token} {
		if request(auth) == nil {
			t.Fatal("alternate or whitespace credential admitted")
		}
	}
	if calls != 0 {
		t.Fatal("invalid raw framing sent online")
	}
	if request(token) != nil || request("Bearer "+token) != nil || calls != 2 {
		t.Fatal("explicit raw/Bearer profile did not authenticate both")
	}
	// Two matching authorities are never selected by fallback ordering.
	p, e = New(verifierConfig(t, []credentialProfile{profile, profile}), "", server.Client(), 1)
	if e != nil {
		t.Fatal(e)
	}
	before := calls
	if request(token) == nil || calls != before {
		t.Fatal("ambiguous raw profile sent online")
	}
	// Framing must not select between otherwise matching identity authorities.
	bearer, raw := profile, profile
	bearer.InputAuthorizationSchemes = []string{"Bearer"}
	raw.InputAuthorizationSchemes = []string{"raw-jwt"}
	raw.SubjectPrefix = "other-authority/"
	p, e = New(verifierConfig(t, []credentialProfile{bearer, raw}), "", server.Client(), 1)
	if e != nil {
		t.Fatal(e)
	}
	for _, auth := range []string{token, "Bearer " + token} {
		if request(auth) == nil || calls != before {
			t.Fatal("credential framing selected an ambiguous identity authority")
		}
	}
}

func TestVerifierProfileAssertionsFailClosed(t *testing.T) {
	base := credentialProfile{Algorithm: "HS256", HeaderType: "JWT", SubjectClaim: "id", SubjectPrefix: "auth/", Claims: map[string]string{"type": "auth"}, OnlineMode: "bearer-json", OnlineURL: "http://127.0.0.1:1/verify", AuthorizationScheme: "raw", ResponseSubjectPointer: "/record/id"}
	for name, change := range map[string]func(*credentialProfile){
		"empty claim":                    func(p *credentialProfile) { p.Claims = map[string]string{"type": ""} },
		"empty claim name":               func(p *credentialProfile) { p.Claims = map[string]string{"": "auth"} },
		"empty response assertion":       func(p *credentialProfile) { p.ResponseEquals = map[string]string{"/record/type": ""} },
		"invalid response pointer":       func(p *credentialProfile) { p.ResponseEquals = map[string]string{"record/type": "auth"} },
		"invalid subject pointer escape": func(p *credentialProfile) { p.ResponseSubjectPointer = "/record/~2id" },
		"insecure endpoint":              func(p *credentialProfile) { p.OnlineURL = "http://auth.example/verify" },
	} {
		t.Run(name, func(t *testing.T) {
			profile := base
			change(&profile)
			if _, err := New(verifierConfig(t, []credentialProfile{profile}), "", http.DefaultClient, 1); err == nil {
				t.Fatal("invalid verifier assertions accepted")
			}
		})
	}
	if _, err := New(verifierConfig(t, []credentialProfile{base}), "", http.DefaultClient, 1); err != nil {
		t.Fatal("valid neighboring profile rejected", err)
	}
}
