package capability

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/exposure/internal/config"
)

func projectedReadHarness(t *testing.T, c capability, scope *recordScope, allow bool, backend http.HandlerFunc) (*Proxy, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	c.ContractDigest = capabilityDigest(c)
	cat := organizationPolicyCatalog(c)
	if c.OrganizationContext == "resolved" {
		cat.AuthorizationMode = "application"
		cat.PepPolicyRevision = 1
		cat.CatalogDigest = catalogDigest(cat)
	}
	calls, decisions := new(atomic.Int32), new(atomic.Int32)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "synthetic-backend" || r.Header.Get("X-Authz-Scope") != "" || r.Header.Get("X-Grant-Gateway-Key") != "" {
			t.Error("privileged hop credentials/context invalid")
		}
		backend(w, r)
	}))
	t.Cleanup(upstream.Close)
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
		if strings.Contains(in["canonicalQuery"].(string), "scope_ids") {
			t.Error("injected carrier changed original request binding")
		}
		rec := httptest.NewRecorder()
		echoDecisionMap(t, &allow, in, in["resourceId"].(string), *c.ActionID)(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if scope != nil {
			out["recordScope"] = scope
		}
		if cat.PepPolicyRevision > 0 {
			out["wireVersion"] = 2
			out["pepPolicyRevision"] = cat.PepPolicyRevision
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(grant.Close)
	cfg := config.ProxyConfig{CredentialMode: "trusted", TrustedGatewayKey: "synthetic-gateway", AuthorizationMode: "service-token", UpstreamToken: "synthetic-backend", Origin: upstream.URL, ProviderID: cat.ProviderID, PepClientID: cat.PepClientID, ExpectedCatalogDigest: cat.CatalogDigest, MaxResponseBytes: 1 << 20, MaxRequestBytes: 65536}
	p, err := New(cfg, grant.URL, &http.Client{Timeout: 2 * time.Second}, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return p, calls, decisions
}
func projectedRequest(p *Proxy, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", target, nil)
	req.Header.Set("X-Grant-Gateway-Key", "synthetic-gateway")
	req.Header.Set("X-Operable-Subject", "synthetic-user")
	req.Header.Set("X-Organization-ID", "synthetic-org")
	rec := httptest.NewRecorder()
	p.Handler().ServeHTTP(rec, req)
	return rec
}

func TestPEPNativeRead1080CarrierAndProjection(t *testing.T) {
	c := nativeReadCapability()
	c.OrganizationContext = "resolved"
	c.ResponseProjection.Fields = []string{"id", "metadata.address", "name", "number"}
	ids := nativeTestIDs(1080)
	p, calls, _ := projectedReadHarness(t, c, nativeTestScope(ids), true, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("scope_ids") != "|"+strings.Join(ids, "|")+"|" || q.Get("where") != `(parent != "" && @input.query.scope_ids ~ parent)` || q.Get("select") != "id,metadata.address,name,number,parent" || q.Get("order") != "-name" {
			t.Error("native execution plan differs from catalog")
		}
		page, _ := strconv.Atoi(q.Get("page"))
		start := (page - 1) * 199
		end := min(start+199, len(ids))
		// Precomputed native pages: this HTTP fixture is not a SQL/filter/sort emulator.
		rows := make([]map[string]any, 0, end-start)
		for i := start; i < end; i++ {
			rows = append(rows, map[string]any{"id": fmt.Sprintf("row%d", i), "parent": ids[i], "name": "native", "metadata": map[string]string{"address": "here", "private": "never-public"}, "number": json.Number("9007199254740993"), "private": "never-public"})
		}
		data, _ := json.Marshal(map[string]any{"count": 1080, "page": page, "size": 199, "rows": rows})
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", "native-representation")
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
	})
	for page := 1; page <= 6; page++ {
		w := projectedRequest(p, fmt.Sprintf("/rows?order=-name&page=%d&size=199", page))
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("ETag") != "" || strings.Contains(w.Body.String(), "parent") || strings.Contains(w.Body.String(), "private") || !strings.Contains(w.Body.String(), "9007199254740993") {
			t.Fatal("unsafe projected representation", w.Header())
		}
		var out struct {
			Count int               `json:"count"`
			Rows  []json.RawMessage `json:"rows"`
		}
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Count != 1080 || len(out.Rows) != min(199, 1080-(page-1)*199) {
			t.Fatal("native totals/page changed")
		}
	}
	if calls.Load() != 6 {
		t.Fatal("fanout occurred", calls.Load())
	}
}

func TestPEPReadFailClosedBeforeBackend(t *testing.T) {
	for _, mode := range []string{"deny", "scope-digest", "scope-token", "carrier", "filter-macro", "sort-macro", "private-field", "url-budget", "filter-budget", "expression-budget", "empty"} {
		t.Run(mode, func(t *testing.T) {
			c := nativeReadCapability()
			ids := nativeTestIDs(1)
			scope := nativeTestScope(ids)
			target := "/rows"
			switch mode {
			case "scope-digest":
				scope.Digest = "wrong"
			case "scope-token":
				scope = nativeTestScope([]string{"a"})
			case "carrier":
				target += "?%73cope_ids=forged"
			case "filter-macro":
				target += "?where=" + url.QueryEscape(`@input.auth.id='x'`)
			case "sort-macro":
				target += "?order=@random"
			case "private-field":
				target += "?select=private"
			case "url-budget":
				c.RecordScope.MaxEncodedURLBytes = 8
			case "filter-budget":
				c.RecordScope.MaxFilterBytes = 3
			case "expression-budget":
				target += "?where=" + url.QueryEscape(strings.TrimSuffix(strings.Repeat("name='a'&&", 199), "&&"))
			case "empty":
				scope = nativeTestScope([]string{})
			}
			p, calls, decisions := projectedReadHarness(t, c, scope, mode != "deny", func(w http.ResponseWriter, r *http.Request) {
				if mode != "empty" {
					t.Error("invalid request reached backend")
				}
				if r.URL.Query().Get("where") != "(1 = 0)" {
					t.Error("empty scope not false")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"count":0,"page":1,"rows":[],"size":199}`))
			})
			w := projectedRequest(p, target)
			if mode == "empty" {
				if w.Code != 200 || calls.Load() != 1 {
					t.Fatal(w.Code, w.Body.String())
				}
				return
			}
			if w.Code < 400 || calls.Load() != 0 {
				t.Fatal("failed open", w.Code, calls.Load())
			}
			if (mode == "carrier" || mode == "filter-macro" || mode == "sort-macro" || mode == "private-field" || mode == "expression-budget") && decisions.Load() != 0 {
				t.Fatal("invalid client input sent to Grant")
			}
		})
	}
}

func TestPEPProjectionWithoutScopeAndNativeErrors(t *testing.T) {
	for _, mode := range []string{"detail", "constant-record", "constant-list", "no-query-parameter", "wrong-record", "native400", "native404", "unexpected-status", "extra-envelope", "bad-json"} {
		t.Run(mode, func(t *testing.T) {
			c := nativeReadCapability()
			c.RecordScope = nil
			c.ResponseProjection.InternalScopeField = ""
			c.ResponseProjection.QueryParameter = "choose"
			c.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "choose", Format: "text", MaxBytes: 1024}}}
			target := "/rows"
			root := ""
			list := mode == "constant-list" || mode == "extra-envelope"
			if !list {
				c.ResponseProjection.RecordPointer = &root
				c.ResponseProjection.ListItemsPointer = nil
				c.ResponseProjection.EnvelopeFields = nil
			}
			if mode == "detail" || mode == "wrong-record" {
				c.PathTemplate = "/rows/{id}"
				c.Resource = &resource{Type: "row", ID: extractor{Kind: "pathSegment", Name: "id", Format: "asciiToken"}}
				c.ResponseProjection.InternalScopeField = "id"
				target = "/rows/row1?choose=name"
			}
			if mode == "no-query-parameter" {
				c.ResponseProjection.QueryParameter = ""
				c.Query = queryPolicy{Mode: "none"}
			}
			p, calls, _ := projectedReadHarness(t, c, nil, true, func(w http.ResponseWriter, r *http.Request) {
				expected := "id,name"
				if mode == "no-query-parameter" {
					expected = ""
				}
				if r.URL.Query().Get("choose") != expected {
					t.Error("projection parameter was inferred or not injected", r.URL.RawQuery)
				}
				w.Header().Set("Content-Type", "application/json")
				switch mode {
				case "native400":
					w.WriteHeader(400)
					_, _ = w.Write([]byte(`{"native":"bad filter"}`))
					return
				case "native404":
					w.WriteHeader(404)
					_, _ = w.Write([]byte(`{"native":"missing"}`))
					return
				case "unexpected-status":
					w.WriteHeader(418)
					_, _ = w.Write([]byte(`{"private":"error"}`))
					return
				case "bad-json":
					_, _ = w.Write([]byte(`{"id":"row1","id":"other"}`))
					return
				}
				id := "row1"
				if mode == "wrong-record" {
					id = "other"
				}
				row := map[string]string{"id": id, "name": "native", "private": "secret"}
				if list {
					out := map[string]any{"count": 1, "page": 1, "rows": []map[string]string{row}, "size": 1}
					if mode == "extra-envelope" {
						out["private"] = "secret"
					}
					_ = json.NewEncoder(w).Encode(out)
				} else {
					_ = json.NewEncoder(w).Encode(row)
				}
			})
			w := projectedRequest(p, target)
			switch mode {
			case "native400":
				if w.Code != 400 || w.Body.String() != `{"native":"bad filter"}` {
					t.Fatal(w.Code, w.Body.String())
				}
			case "native404":
				if w.Code != 404 || w.Body.String() != `{"native":"missing"}` {
					t.Fatal(w.Code, w.Body.String())
				}
			case "wrong-record", "unexpected-status", "extra-envelope", "bad-json":
				if w.Code != 502 {
					t.Fatal(w.Code, w.Body.String())
				}
			default:
				if w.Code != 200 || strings.Contains(w.Body.String(), "secret") || mode == "detail" && strings.Contains(w.Body.String(), "row1") {
					t.Fatal(w.Code, w.Body.String())
				}
			}
			if calls.Load() != 1 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("native forwarding/no-store changed")
			}
		})
	}
}

func TestPEPReadRejectsBadReturnedCandidate(t *testing.T) {
	for _, candidate := range []any{"", "a", "A00000000000000", "a0000000000000%", "a0000000000000_", "a99999999999999", nil, []string{"a00000000000000"}} {
		t.Run(fmt.Sprint(candidate), func(t *testing.T) {
			c := nativeReadCapability()
			p, _, _ := projectedReadHarness(t, c, nativeTestScope(nativeTestIDs(1)), true, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"count": 1, "page": 1, "size": 1, "rows": []map[string]any{{"parent": candidate, "id": "row1", "name": "native"}}})
			})
			w := projectedRequest(p, "/rows")
			if w.Code != 502 || strings.Contains(w.Body.String(), "native") {
				t.Fatal("bad candidate leaked", w.Code, w.Body.String())
			}
		})
	}
}

func TestPEPReadFilteredNativeTotalAndClientExpressionBoundary(t *testing.T) {
	for _, clientLeaves := range []int{2, 198, 199, 200} {
		t.Run(fmt.Sprint(clientLeaves), func(t *testing.T) {
			c := nativeReadCapability()
			ids := nativeTestIDs(1080)
			filter := `name='a' || name='b'`
			if clientLeaves != 2 {
				filter = strings.TrimSuffix(strings.Repeat("name='a'&&", clientLeaves), "&&")
			}
			p, calls, _ := projectedReadHarness(t, c, nativeTestScope(ids), true, func(w http.ResponseWriter, r *http.Request) {
				query := r.URL.Query()
				if !strings.HasPrefix(query.Get("where"), `(parent != "" && @input.query.scope_ids ~ parent) && (`) || query.Get("select") != "name,parent" {
					t.Error("client predicate/projection escaped native plan")
				}
				// Preserve independently supplied native filtered totals and page, not local recomputation.
				rows := make([]map[string]string, 97)
				for i := range rows {
					rows[i] = map[string]string{"id": "hidden", "parent": ids[97+i], "name": "a"}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"count": 534, "page": 2, "size": 97, "rows": rows})
			})
			out := projectedRequest(p, "/rows?page=2&size=97&select=name&where="+url.QueryEscape(filter))
			if clientLeaves > 198 {
				if out.Code != 422 || calls.Load() != 0 {
					t.Fatal("expression boundary failed open", out.Code, calls.Load())
				}
				return
			}
			if out.Code != 200 || calls.Load() != 1 {
				t.Fatal(out.Code, out.Body.String())
			}
			var body struct {
				Count, Page, Size int
				Rows              []map[string]any
			}
			if json.Unmarshal(out.Body.Bytes(), &body) != nil || body.Count != 534 || body.Page != 2 || body.Size != 97 || len(body.Rows) != 97 {
				t.Fatal("native filtered envelope changed")
			}
			for _, row := range body.Rows {
				if len(row) != 1 || row["name"] != "a" {
					t.Fatal("internal/unselected field exposed", row)
				}
			}
		})
	}
}
