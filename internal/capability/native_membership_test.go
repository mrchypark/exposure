package capability

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func nativeReadCapability() capability {
	c := organizationPolicyCapability("required")
	c.Method = "GET"
	c.PathTemplate = "/rows"
	c.Request.Authorization = "service-token"
	c.Response.MaxBytes = 1 << 20
	c.Response.ForwardHeaders = []string{"content-type", "content-length", "etag"}
	c.Response.ErrorStatuses = []int{400, 404}
	c.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "select", Format: "text", MaxBytes: 4096}, {Name: "where", Format: "text", MaxBytes: 4096}, {Name: "order", Format: "text", MaxBytes: 128}, {Name: "page", Format: "uint"}, {Name: "size", Format: "uint"}}}
	c.RecordScope = &recordScopePolicy{Transport: nativeMembershipTransport, FilterParameter: "where", RowKey: "parent", Grammar: "fexpr", MaxIDs: 1080, MaxFilterBytes: 3500, AllowedFields: []string{"id", "name", "parent"}, SortParameter: "order", Pagination: &paginationPolicy{PageParameter: "page", PageSizeParameter: "size"}, ProjectionParameter: "select", ScopeParameter: "scope_ids", ScopeReference: "@input.query.scope_ids", TokenLength: 15, TokenFormat: "lowerAsciiAlnum", MaxExpressions: 200, MaxEncodedURLBytes: 32768}
	items := "/rows"
	c.ResponseProjection = &responseProjectionPolicy{ListItemsPointer: &items, Fields: []string{"id", "name"}, InternalScopeField: "parent", EnvelopeFields: []string{"count", "page", "rows", "size"}}
	c.ContractDigest = capabilityDigest(c)
	return c
}
func nativeTestIDs(n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("a%014d", i)
	}
	return ids
}
func nativeTestScope(ids []string) *recordScope {
	return &recordScope{IDs: ids, Digest: scopeIDsDigest(ids)}
}

func TestNativeMembershipBudgetsAndCarrier(t *testing.T) {
	c := nativeReadCapability()
	if err := validateCapability(c); err != nil {
		t.Fatal(err)
	}
	p := c.RecordScope
	ids := nativeTestIDs(1080)
	raw := "page=2&order=-name&where=" + url.QueryEscape(`name='a' || name='b'`)
	result, err := applyRecordScope(raw, p, nativeTestScope(ids))
	if err != nil {
		t.Fatal(err)
	}
	q, err := url.ParseQuery(result)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("scope_ids") != "|"+strings.Join(ids, "|")+"|" || q.Get("where") != `(parent != "" && @input.query.scope_ids ~ parent) && (name = "a" || name = "b")` || !strings.HasPrefix(result, "page=2&order=-name&where=") {
		t.Fatal("unbound carrier/filter", result)
	}
	t.Logf("1080-ID carrier bytes=%d encoded query bytes=%d", len(q.Get("scope_ids")), len(result))
	empty, err := applyRecordScope("", p, nativeTestScope([]string{}))
	if err != nil {
		t.Fatal(err)
	}
	eq, _ := url.ParseQuery(empty)
	if eq.Get("where") != "(1 = 0)" {
		t.Fatal("empty scope not false")
	}
	for _, count := range []int{198, 199, 200} {
		filter := strings.TrimSuffix(strings.Repeat("name='a'&&", count), "&&")
		copy := *p
		copy.MaxFilterBytes = 65536
		_, err := applyRecordScope("where="+url.QueryEscape(filter), &copy, nativeTestScope(ids[:1]))
		if (err == nil) != (count == 198) {
			t.Fatalf("client leaves=%d err=%v", count, err)
		}
	}
	for _, bad := range []string{"scope_ids=x", "%73cope_ids=x", "SCOPE_IDS=x", "scope_ids=x&scope_ids=y", "where=" + url.QueryEscape(`@input.query.scope_ids~parent`), "order=@random", "order=private", "where=" + url.QueryEscape(`private='x'`)} {
		if validateScopeRequest(bad, p) == nil {
			t.Fatalf("unsafe query admitted: %s", bad)
		}
	}
	for _, bad := range []string{"", "a", "A00000000000000", "a0000000000000%", "a0000000000000_", "a0000000000000|", "a00000000000000x", "a000000000000é"} {
		if _, err := applyRecordScope("", p, nativeTestScope([]string{bad})); err == nil {
			t.Fatalf("bad token %q admitted", bad)
		}
	}
	for _, bad := range []*recordScope{{IDs: nil}, {IDs: []string{ids[1], ids[0]}}, {IDs: []string{ids[0], ids[0]}}, {IDs: ids, Digest: "wrong"}, nativeTestScope(nativeTestIDs(1081))} {
		if _, err := applyRecordScope("", p, bad); err == nil {
			t.Fatal("bad scope admitted")
		}
	}
	small := *p
	small.MaxFilterBytes = 3
	if _, err := applyRecordScope("", &small, nativeTestScope(ids[:1])); err == nil {
		t.Fatal("filter byte ceiling ignored")
	}
	// Width is policy data, not a native backend constant.
	narrow := *p
	narrow.TokenLength = 4
	if _, err := applyRecordScope("", &narrow, nativeTestScope([]string{"ab12"})); err != nil {
		t.Fatal("configured token width rejected", err)
	}
}

func TestNativeMembershipCatalogAdmission(t *testing.T) {
	for name, change := range map[string]func(*capability){
		"case":                      func(c *capability) { c.RecordScope.Transport = "Native-query-membership" },
		"wrong reference carrier":   func(c *capability) { c.RecordScope.ScopeReference = "@input.query.other" },
		"expression injection":      func(c *capability) { c.RecordScope.ScopeReference = "@input.query.scope_ids || true" },
		"reference segment":         func(c *capability) { c.RecordScope.ScopeReference = "@input..scope_ids" },
		"zero width":                func(c *capability) { c.RecordScope.TokenLength = 0 },
		"unsupported alphabet":      func(c *capability) { c.RecordScope.TokenFormat = "ascii" },
		"no guard budget":           func(c *capability) { c.RecordScope.MaxExpressions = 1 },
		"native expression ceiling": func(c *capability) { c.RecordScope.MaxExpressions = 201 },
		"missing projection":        func(c *capability) { c.ResponseProjection = nil },
		"missing candidate":         func(c *capability) { c.ResponseProjection.InternalScopeField = "" },
		"caller carrier": func(c *capability) {
			c.Query.Parameters = append(c.Query.Parameters, queryParam{Name: "scope_ids", Format: "text", MaxBytes: 128})
		},
		"write":          func(c *capability) { c.Method = "PATCH" },
		"ctx":            func(c *capability) { c.RecordScope.ContextParameters = []string{"hint"} },
		"wrong upstream": func(c *capability) { c.Request.Authorization = "forward-user" },
	} {
		t.Run(name, func(t *testing.T) {
			c := nativeReadCapability()
			change(&c)
			if validateCapability(c) == nil {
				t.Fatal("unsafe native policy admitted")
			}
		})
	}
	c := nativeReadCapability()
	c.OrganizationContext = "resolved"
	if err := validateCapability(c); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c.RecordScope)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"scopeParameter", "scopeReference", "tokenLength", "tokenFormat", "maxExpressions", "maxEncodedURLBytes"} {
		var members map[string]json.RawMessage
		_ = json.Unmarshal(b, &members)
		members[field] = json.RawMessage("null")
		bad, _ := json.Marshal(members)
		var got recordScopePolicy
		if strictJSON(bad, &got) == nil {
			t.Fatalf("null %s admitted", field)
		}
	}
}
