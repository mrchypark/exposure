package capability

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestProjectionObjectRootDescendants(t *testing.T) {
	c := nativeReadCapability()
	c.RecordScope = nil
	root := ""
	c.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "choose", Format: "text", MaxBytes: 1024}}}
	c.ResponseProjection = &responseProjectionPolicy{RecordPointer: &root, Fields: []string{"id", "metadata"}, QueryParameter: "choose"}
	if err := validateCapability(c); err != nil {
		t.Fatal(err)
	}
	input := []byte(`{"id":"r","metadata":{"address":"here","time_zone":"UTC","timezone":"UTC","private":"hidden","number":9007199254740993},"private":"hidden"}`)
	out, err := projectResponse(input, c, "choose=metadata.address,metadata.time_zone,metadata.timezone", nil)
	if err != nil || string(out) != `{"metadata":{"address":"here","time_zone":"UTC","timezone":"UTC"}}` {
		t.Fatal(string(out), err)
	}
	for _, bad := range []string{"metadata.*", "metadata:excerpt", "metadata[0]", "metadata.address.*", "private"} {
		if _, err := requestedProjection("choose="+url.QueryEscape(bad), c); err == nil {
			t.Fatal("invalid descendant", bad)
		}
	}
	c.ResponseProjection.Fields = []string{"metadata.address"}
	if _, err := requestedProjection("choose=metadata", c); err == nil {
		t.Fatal("child grants ancestor")
	}
	c.ResponseProjection.Fields = []string{"metadata"}
	if _, err := projectResponse([]byte(`{"metadata":[{"address":"secret"}]}`), c, "choose=metadata.address", nil); err == nil {
		t.Fatal("array traversal admitted")
	}
	out, err = projectResponse(input, c, "", nil)
	if err != nil || !strings.Contains(string(out), "9007199254740993") {
		t.Fatal(string(out), err)
	}
}

func TestIntegratedNoScopeSignedSort(t *testing.T) {
	c := nativeReadCapability()
	c.RecordScope = nil
	c.ResponseProjection.InternalScopeField = ""
	c.ResponseProjection.QueryParameter = "select"
	c.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "select", Format: "text", MaxBytes: 1024}, {Name: "order", Format: "text", MaxBytes: 512}, {Name: "where", Format: "text", MaxBytes: 4096}}}
	c.DataConditions = &dataConditionsPolicy{FilterParameter: "where", AllowedFields: []string{"id", "published_at"}, MaxFilterBytes: 3500, MaxExpressions: 200, Rules: []dataConditionRule{{Field: "published", Operator: "eq", Source: "literal", Value: json.RawMessage("true")}}, SortParameter: "order"}
	p, calls, decisions := projectedReadHarness(t, c, nil, true, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("order") != "-published_at,-id" {
			t.Error("native order changed", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count":1,"page":1,"size":1,"rows":[{"id":"row","name":"a","published":true}]}`))
	})
	out := projectedRequest(p, "/rows?order=-published_at,-id")
	if out.Code != 200 || calls.Load() != 1 {
		t.Fatal(out.Code, out.Body.String())
	}
	for _, bad := range []string{"-private", "@random", "metadata.secret", "id:lower", "--id"} {
		before := decisions.Load()
		out = projectedRequest(p, "/rows?order="+url.QueryEscape(bad))
		if out.Code != 422 || calls.Load() != 1 || decisions.Load() != before {
			t.Fatal("unsafe sort reached backend/Grant", bad, out.Code)
		}
	}
	scoped := nativeReadCapability()
	scoped.DataConditions = &dataConditionsPolicy{FilterParameter: "where", MaxFilterBytes: 3500, MaxExpressions: 200, Rules: []dataConditionRule{{Field: "published", Operator: "eq", Source: "literal", Value: json.RawMessage("true")}}, SortParameter: "order"}
	if err := validateCapability(scoped); err != nil {
		t.Fatal(err)
	}
	scoped.RecordScope.SortParameter = ""
	if err := validateCapability(scoped); err != nil {
		t.Fatal("effective data sort fallback rejected", err)
	}
	scoped.RecordScope.SortParameter = "different"
	if validateCapability(scoped) == nil {
		t.Fatal("sort role mismatch admitted")
	}
}

func configuredMutationFixture(t *testing.T, method string) capability {
	t.Helper()
	c, f, b := pepMutationFixture(method)
	action := "object.mutate"
	c.Version = 1
	c.ActionID = &action
	c.Resource.ID.Format = "asciiToken"
	c.Request.FieldConstraints = f
	c.Request.ScopeBinding = b
	c.OrganizationContext = "required"
	c.Request.ForwardHeaders = []string{"content-type"}
	c.Response = responsePolicy{MaxBytes: 65536, ForwardHeaders: []string{"content-type", "x-public"}, Redirects: "deny", ErrorStatuses: []int{400, 404}}
	if method != "POST" {
		b.DenialResponse = &dataConditionDenialResponse{Status: 404, Body: json.RawMessage(`{"code":404,"message":"not found"}`)}
	}
	root := ""
	c.ResponseProjection = &responseProjectionPolicy{RecordPointer: &root, Fields: []string{"id", "name"}}
	c.ContractDigest = capabilityDigest(c)
	return c
}

func TestIntegratedMutationUniformLookupDenialBytesAndHeaders(t *testing.T) {
	var baselineBody string
	var baselineHeaders http.Header
	for _, mode := range []string{"foreign", "missing", "valid", "wrong-response-parent", "wrong-response-id", "malformed", "dependency", "empty"} {
		t.Run(mode, func(t *testing.T) {
			c := configuredMutationFixture(t, "PATCH")
			scope := pepMutationScope("aaaa")
			if mode == "empty" {
				scope = pepMutationScope()
				scope.IDs = []string{}
				scope.Digest = scopeIDsDigest(scope.IDs)
			}
			lookups, writes := 0, 0
			p, _, _ := projectedReadHarness(t, c, scope, true, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					writes++
					w.Header().Set("Content-Type", "application/json")
					if mode == "wrong-response-parent" {
						_, _ = w.Write([]byte(`{"id":"zzzz","parent":"cccc","name":"ok"}`))
						return
					}
					if mode == "wrong-response-id" {
						_, _ = w.Write([]byte(`{"id":"yyyy","parent":"aaaa","name":"ok"}`))
						return
					}
					_, _ = w.Write([]byte(`{"id":"zzzz","parent":"aaaa","name":"ok","secret":true}`))
					return
				}
				lookups++
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("X-Public", "backend-only-missing-oracle")
				if mode == "missing" {
					w.WriteHeader(404)
					_, _ = w.Write([]byte("{ \"message\" : \"not found\", \"code\":404 }\n"))
					return
				}
				if mode == "dependency" {
					w.WriteHeader(503)
					return
				}
				parent := "cccc"
				if mode == "valid" || strings.HasPrefix(mode, "wrong-response-") {
					parent = "aaaa"
				}
				if mode == "malformed" {
					parent = ""
				}
				_, _ = w.Write([]byte(`{"id":"zzzz","parent":"` + parent + `"}`))
			})
			r := httptest.NewRequest("PATCH", "/objects/zzzz", strings.NewReader(`{"name":"ok"}`))
			r.Header.Set("X-Grant-Gateway-Key", "synthetic-gateway")
			r.Header.Set("X-Operable-Subject", "synthetic-user")
			r.Header.Set("X-Organization-ID", "synthetic-org")
			r.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			p.Handler().ServeHTTP(out, r)
			expected := 404
			if mode == "valid" {
				expected = 200
			}
			if mode == "malformed" || mode == "empty" {
				expected = 403
			}
			if mode == "dependency" {
				expected = 502
			}
			if strings.HasPrefix(mode, "wrong-response-") {
				expected = 502
			}
			if out.Code != expected || out.Header().Get("Cache-Control") != "no-store" {
				t.Fatal(out.Code, out.Body.String())
			}
			if mode == "foreign" {
				baselineBody = out.Body.String()
				baselineHeaders = out.Header().Clone()
			}
			if mode == "missing" && (out.Body.String() != baselineBody || !reflect.DeepEqual(out.Header(), baselineHeaders)) {
				t.Fatal("existence oracle", out.Body.String(), out.Header(), baselineBody, baselineHeaders)
			}
			if mode == "valid" || strings.HasPrefix(mode, "wrong-response-") {
				if writes != 1 || strings.Contains(out.Body.String(), "secret") {
					t.Fatal("valid neighbor/projection", out.Body.String())
				}
				if strings.HasPrefix(mode, "wrong-response-") && !strings.Contains(out.Body.String(), "unknown_outcome") {
					t.Fatal("write outcome falsely known", out.Body.String())
				}
			} else if writes != 0 {
				t.Fatal("denial wrote")
			}
			if mode == "empty" && lookups != 0 {
				t.Fatal("empty scope lookup")
			}
		})
	}
}

func TestMutationLookupDenialAdmissionAndSentinel(t *testing.T) {
	c := configuredMutationFixture(t, "PATCH")
	if err := validateCapability(c); err != nil {
		t.Fatal(err)
	}
	original := capabilityDigest(c)
	raw, _ := json.Marshal(c.Request.ScopeBinding)
	if !strings.Contains(string(raw), `},"denialResponse":`) {
		t.Fatal("denial not appended", string(raw))
	}
	for _, bad := range []string{strings.Replace(string(raw), `"denialResponse"`, `"DenialResponse"`, 1), strings.Replace(string(raw), `"denialResponse":{"status":404,"body":{"code":404,"message":"not found"}}`, `"denialResponse":null`, 1)} {
		var b scopeBindingPolicy
		if strictJSON([]byte(bad), &b) == nil {
			t.Fatal("ambiguous denial policy accepted", bad)
		}
	}
	for _, body := range []string{`null`, `[]`, `{"a":1,"a":2}`, `{"large":"` + strings.Repeat("x", 4096) + `"}`} {
		b := *c.Request.ScopeBinding
		d := *b.DenialResponse
		d.Body = json.RawMessage(body)
		b.DenialResponse = &d
		if validateMutationPolicy(c, c.Request.FieldConstraints, &b) == nil {
			t.Fatal("invalid denial", body)
		}
	}
	no404 := c
	no404.Response.ErrorStatuses = []int{400}
	if validateCapability(no404) == nil {
		t.Fatal("undeclared404 accepted")
	}
	b := *c.Request.ScopeBinding
	d := *b.DenialResponse
	d.Status = 403
	b.DenialResponse = &d
	if validateMutationPolicy(c, c.Request.FieldConstraints, &b) == nil {
		t.Fatal("non404 denial accepted")
	}
	b = *c.Request.ScopeBinding
	b.DenialResponse = nil
	c.Request.ScopeBinding = &b
	if capabilityDigest(c) == original {
		t.Fatal("denial omitted from digest")
	}
	create := configuredMutationFixture(t, "POST")
	create.Request.ScopeBinding.DenialResponse = &d
	if validateCapability(create) == nil {
		t.Fatal("create denial mapping accepted")
	}
	for _, mode := range []string{"foreign", "malformed", "wrong-id", "expired", "valid", "create"} {
		method := "PATCH"
		if mode == "create" {
			method = "POST"
		}
		c, f, b := pepMutationFixture(method)
		now := pepMutationNow
		body := []byte(`{"name":"ok"}`)
		if mode == "create" {
			body = []byte(`{"parent":"cccc","name":"ok"}`)
		}
		lookup := func(context.Context, string, string, uint64) (io.ReadCloser, error) {
			id, parent := "zzzz", "cccc"
			if mode == "malformed" {
				parent = ""
			}
			if mode == "wrong-id" {
				id = "yyyy"
			}
			if mode == "valid" {
				parent = "aaaa"
			}
			if mode == "expired" {
				now = now.Add(2 * time.Second)
			}
			return io.NopCloser(strings.NewReader(`{"id":"` + id + `","parent":"` + parent + `"}`)), nil
		}
		_, err := prepareScopeMutation(context.Background(), c, f, b, body, map[string]string{"key": "zzzz"}, pepMutationScope("aaaa"), pepMutationNow.Add(time.Second), lookup, func() time.Time { return now })
		if errors.Is(err, errMutationParentDenied) != (mode == "foreign") {
			t.Fatal("denial sentinel broadened", mode, err)
		}
		if (err == nil) != (mode == "valid") {
			t.Fatal(mode, err)
		}
	}
}

func TestQueryOmitCannotDropResourceSelector(t *testing.T) {
	c := nativeReadCapability()
	c.RecordScope = nil
	c.ResponseProjection = nil
	c.Resource.ID = extractor{Kind: "queryScalar", Name: "hint", Format: "asciiToken"}
	c.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "hint", Format: "text", MaxBytes: 64, OmitFromUpstream: true}}}
	if validateQueryHints(c) == nil {
		t.Fatal("resource selector omitted")
	}
	c.Resource.ID = extractor{Kind: "constant", Value: "all"}
	if err := validateQueryHints(c); err != nil {
		t.Fatal("actual no-op rejected", err)
	}
}

func TestIntegratedExactDottedFilterFields(t *testing.T) {
	c := nativeReadCapability()
	c.RecordScope.AllowedFields = []string{"id", "metadata.realtimeAnomaly.enabled", "metadata.realtimeAnomaly.source", "name", "parent"}
	ids := nativeTestIDs(1)
	p, calls, decisions := projectedReadHarness(t, c, nativeTestScope(ids), true, func(w http.ResponseWriter, r *http.Request) {
		filter := r.URL.Query().Get("where")
		if !strings.Contains(filter, `metadata.realtimeAnomaly.enabled = true`) || !strings.Contains(filter, `metadata.realtimeAnomaly.source = "koimpo"`) || !strings.Contains(filter, `name !~ "hidden"`) {
			t.Error("native dotted filter changed", filter)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count":0,"page":1,"size":1,"rows":[]}`))
	})
	raw := `metadata.realtimeAnomaly.enabled=true && (metadata.realtimeAnomaly.source="koimpo" || name!~"hidden")`
	if out := projectedRequest(p, "/rows?where="+url.QueryEscape(raw)); out.Code != 200 || calls.Load() != 1 {
		t.Fatal(out.Code, out.Body.String())
	}
	for _, field := range []string{"metadata", "metadata.realtimeAnomaly", "metadata.realtimeAnomaly.private", "metadata.*", "@request.auth.id", "metadata:lower", "metadata..enabled", "metadata[0].enabled"} {
		before := decisions.Load()
		out := projectedRequest(p, "/rows?where="+url.QueryEscape(field+`="private"`))
		if out.Code != 422 || calls.Load() != 1 || decisions.Load() != before {
			t.Fatal("undeclared dotted field forwarded", field, out.Code)
		}
	}
	rootOnly := nativeReadCapability()
	rootOnly.RecordScope.AllowedFields = []string{"id", "metadata", "name", "parent"}
	if _, _, err := scopeClientFilter(`metadata.realtimeAnomaly.enabled=true`, rootOnly.RecordScope); err == nil {
		t.Fatal("root filter grant expanded downward")
	}
	for _, bad := range []string{"metadata..enabled", "metadata.*", "metadata:lower", "@metadata.enabled", "metadata[0].enabled"} {
		invalid := nativeReadCapability()
		invalid.RecordScope.AllowedFields = []string{bad, "parent"}
		if validateRecordScope(invalid) == nil {
			t.Fatal("invalid catalog filter path", bad)
		}
	}
	c.RecordScope.RowKey = "metadata.parent"
	if validateRecordScope(c) == nil {
		t.Fatal("dotted scope key admitted")
	}
	unscoped := nativeReadCapability()
	unscoped.RecordScope = nil
	unscoped.ResponseProjection.InternalScopeField = ""
	unscoped.ResponseProjection.QueryParameter = "select"
	unscoped.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "select", Format: "text", MaxBytes: 1024}, {Name: "where", Format: "text", MaxBytes: 4096}}}
	unscoped.DataConditions = &dataConditionsPolicy{FilterParameter: "where", AllowedFields: []string{"metadata.realtimeAnomaly.enabled"}, MaxFilterBytes: 3500, MaxExpressions: 200, Rules: []dataConditionRule{{Field: "published", Operator: "eq", Source: "literal", Value: json.RawMessage("true")}}}
	if err := validateCapability(unscoped); err != nil {
		t.Fatal("unscoped explicit dotted allowlist rejected", err)
	}
	unscoped.DataConditions.Rules[0].Field = "metadata.published"
	if validateCapability(unscoped) == nil {
		t.Fatal("dotted server predicate added implicitly")
	}
}
