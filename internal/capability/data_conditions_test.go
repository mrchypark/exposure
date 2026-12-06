package capability

import (
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ganigeorgiev/fexpr"
)

func dataConditionTestPolicy() *dataConditionsPolicy {
	return &dataConditionsPolicy{
		FilterParameter: "where", AllowedFields: []string{"id", "name"},
		MaxFilterBytes: 4096, MaxExpressions: 200,
		Rules: []dataConditionRule{
			{Field: "published", Operator: "eq", Source: "literal", Value: json.RawMessage(`true`)},
			{Field: "plantId", Operator: "eq", Source: "query", Parameter: "plant", DefaultValue: json.RawMessage(`""`)},
		},
	}
}

func dataConditionTestCapability() capability {
	items := "/rows"
	return capability{
		Method: "GET", AccessMode: "authorized", Resource: &resource{},
		Request: requestPolicy{Body: "none", Authorization: "service-token"},
		Query: queryPolicy{Mode: "allowlist", Parameters: []queryParam{
			{Name: "where", Format: "text", MaxBytes: 4096},
			{Name: "plant", Format: "text", MaxBytes: 128},
			{Name: "select", Format: "text", MaxBytes: 4096},
		}},
		ResponseProjection: &responseProjectionPolicy{ListItemsPointer: &items, Fields: []string{"id", "name"}, EnvelopeFields: []string{"rows"}, QueryParameter: "select"},
	}
}

func TestDataConditionsWire(t *testing.T) {
	p := dataConditionTestPolicy()
	p.DenialResponse = &dataConditionDenialResponse{404, json.RawMessage(`{"status":404,"message":"Not found.","data":{}}`)}
	wire, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	const expected = `{"filterParameter":"where","allowedFields":["id","name"],"maxFilterBytes":4096,"maxExpressions":200,"rules":[{"field":"published","operator":"eq","source":"literal","value":true},{"field":"plantId","operator":"eq","source":"query","parameter":"plant","defaultValue":""}],"denialResponse":{"status":404,"body":{"status":404,"message":"Not found.","data":{}}}}`
	if string(wire) != expected {
		t.Fatal("wire field order changed", string(wire))
	}
	var decoded dataConditionsPolicy
	if err := json.Unmarshal(wire, &decoded); err != nil || !reflect.DeepEqual(p, &decoded) {
		t.Fatal("roundtrip", err)
	}
	for _, bad := range []string{
		`null`, `[]`, `{"rules":null}`, `{"Rules":[]}`, `{"unknown":1}`,
		`{"maxExpressions":1,"maxExpressions":2}`,
		`{"rules":[null]}`, `{"rules":[{"Field":"a"}]}`,
		`{"rules":[{"field":"a","field":"b"}]}`,
		`{"rules":[{"value":null}]}`, `{"rules":[{"defaultValue":null}]}`,
		`{"denialResponse":null}`, `{"denialResponse":{"Status":404}}`,
		`{"denialResponse":{"body":{"x":1,"x":2}}}`,
	} {
		t.Run(bad, func(t *testing.T) {
			var got dataConditionsPolicy
			if json.Unmarshal([]byte(bad), &got) == nil {
				t.Fatal("accepted invalid wire", bad)
			}
		})
	}
}

func TestDataConditionsResolveClockQueryAndEscapes(t *testing.T) {
	p := dataConditionTestPolicy()
	p.Rules = append(p.Rules,
		dataConditionRule{Field: "start", Operator: "lte", Source: "requestTime", Format: "utcMillis"},
		dataConditionRule{Field: "end", Operator: "gt", Source: "requestTime", Format: "rfc3339Nano"},
	)
	now := time.Date(2026, 12, 6, 12, 34, 56, 123456789, time.FixedZone("offset", 9*3600))
	resolved, err := resolveDataConditions(p, "", now)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`(published = true)`, `(plantId = "")`, `(start <= "2026-12-06 03:34:56.123Z")`, `(end > "2026-12-06T03:34:56.123456789Z")`}
	if !reflect.DeepEqual(resolved.Clauses, want) || resolved.LeafCost != 4 || !reflect.DeepEqual(resolved.NeededFields, []string{"end", "plantId", "published", "start"}) {
		t.Fatal("incorrect resolved criteria", resolved)
	}
	if err := checkDataConditions([]byte(`{"published":true,"plantId":"","start":"2026-12-06 03:34:56.123Z","end":"2026-12-06T03:34:56.123456790Z"}`), &responseProjectionPolicy{RecordPointer: new(string)}, resolved); err != nil {
		t.Fatal("clock postcheck mismatch", err)
	}
	text := "한글 café 雪 😀\\\"\n\r\t\u2028" + ` || published = false`
	resolved, err = resolveDataConditions(dataConditionTestPolicy(), url.Values{"plant": {text}}.Encode(), now)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := fexpr.Parse(strings.Join(resolved.Clauses, " && "))
	if err != nil || len(groups) != 2 {
		t.Fatal("invalid native predicate", err, resolved.Clauses)
	}
	group, ok := groups[1].Item.([]fexpr.ExprGroup)
	if !ok || len(group) != 1 {
		t.Fatal("escaped text changed predicate shape", groups)
	}
	expr, ok := group[0].Item.(fexpr.Expr)
	if !ok || expr.Right.Type != fexpr.TokenText || expr.Right.Literal != text {
		t.Fatal("native scalar did not roundtrip", expr.Right.Literal, text)
	}
	body, _ := json.Marshal(map[string]any{"published": true, "plantId": text})
	if err := checkDataConditions(body, &responseProjectionPolicy{RecordPointer: new(string)}, resolved); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"plant=a&plant=b", "other=a&other=b", "plant=a&%70lant=b", "plant=%ZZ", "plant=%00", "plant=%FF"} {
		if _, err := resolveDataConditions(dataConditionTestPolicy(), raw, now); err == nil {
			t.Fatal("accepted invalid query", raw)
		}
	}
	p = dataConditionTestPolicy()
	p.Rules[1].DefaultValue = nil
	if _, err := resolveDataConditions(p, "", now); err == nil {
		t.Fatal("missing query without default accepted")
	}
	if _, err := resolveDataConditions(p, "plant=", now); err != nil {
		t.Fatal("explicit empty string rejected", err)
	}
}

func TestDataConditionsAdmission(t *testing.T) {
	if err := validateDataConditions(dataConditionTestCapability(), dataConditionTestPolicy()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*capability, *dataConditionsPolicy){
		"write":                      func(c *capability, p *dataConditionsPolicy) { c.Method = "POST" },
		"public":                     func(c *capability, p *dataConditionsPolicy) { c.AccessMode = "public" },
		"no service token":           func(c *capability, p *dataConditionsPolicy) { c.Request.Authorization = "" },
		"no projection":              func(c *capability, p *dataConditionsPolicy) { c.ResponseProjection = nil },
		"no fields":                  func(c *capability, p *dataConditionsPolicy) { p.AllowedFields = nil },
		"no list filter":             func(c *capability, p *dataConditionsPolicy) { p.FilterParameter = "" },
		"missing filter declaration": func(c *capability, p *dataConditionsPolicy) { c.Query.Parameters = c.Query.Parameters[1:] },
		"missing source declaration": func(c *capability, p *dataConditionsPolicy) { c.Query.Parameters = c.Query.Parameters[:1] },
		"repeated source":            func(c *capability, p *dataConditionsPolicy) { c.Query.Parameters[1].Repeated = true },
		"required source":            func(c *capability, p *dataConditionsPolicy) { c.Query.Parameters[1].Required = true },
		"unbounded source":           func(c *capability, p *dataConditionsPolicy) { c.Query.Parameters[1].MaxBytes = 0 },
		"duplicate query declaration": func(c *capability, p *dataConditionsPolicy) {
			c.Query.Parameters = append(c.Query.Parameters, c.Query.Parameters[0])
		},
		"projection source collision": func(c *capability, p *dataConditionsPolicy) { p.Rules[1].Parameter = "select" },
		"projection filter collision": func(c *capability, p *dataConditionsPolicy) { p.FilterParameter = "select" },
		"two pointers":                func(c *capability, p *dataConditionsPolicy) { c.ResponseProjection.RecordPointer = new(string) },
	} {
		t.Run(name, func(t *testing.T) {
			c, p := dataConditionTestCapability(), dataConditionTestPolicy()
			change(&c, p)
			if validateDataConditions(c, p) == nil {
				t.Fatal("accepted invalid admission")
			}
		})
	}
	c, p := dataConditionTestCapability(), dataConditionTestPolicy()
	c.RecordScope = &recordScopePolicy{Transport: nativeMembershipTransport, FilterParameter: "where", ScopeParameter: "carrier", SortParameter: "order", AllowedFields: p.AllowedFields, Pagination: &paginationPolicy{PageParameter: "page"}}
	if err := validateDataConditions(c, p); err != nil {
		t.Fatal("explicit criterion query role failed", err)
	}
	c.RecordScope.ContextParameters = []string{"plant"}
	if validateDataConditions(c, p) == nil {
		t.Fatal("blanket context role accepted")
	}
	c.RecordScope.ContextParameters = nil
	p.AllowedFields = nil
	if err := validateDataConditions(c, p); err != nil {
		t.Fatal("scope allowlist omission failed", err)
	}
	for _, parameter := range []string{"carrier", "order", "page"} {
		p.Rules[1].Parameter = parameter
		c.Query.Parameters = append(c.Query.Parameters, queryParam{Name: parameter, Format: "text", MaxBytes: 128})
		if validateDataConditions(c, p) == nil {
			t.Fatal("accepted server/query role collision", parameter)
		}
	}
	p.Rules[1].Parameter = "plant"
	p.AllowedFields = []string{"different"}
	if validateDataConditions(c, p) == nil {
		t.Fatal("different scope allowlist accepted")
	}
	c, p = dataConditionTestCapability(), dataConditionTestPolicy()
	c.ResponseProjection.ListItemsPointer = nil
	c.ResponseProjection.RecordPointer = new(string)
	p.FilterParameter = ""
	if err := validateDataConditions(c, p); err != nil {
		t.Fatal("root without native filter rejected", err)
	}
}

func TestDataConditionsInvalidPolicyAndBudgets(t *testing.T) {
	for name, change := range map[string]func(*dataConditionsPolicy){
		"zero bytes":                func(p *dataConditionsPolicy) { p.MaxFilterBytes = 0 },
		"too many bytes":            func(p *dataConditionsPolicy) { p.MaxFilterBytes = 65537 },
		"zero expressions":          func(p *dataConditionsPolicy) { p.MaxExpressions = 0 },
		"native expression ceiling": func(p *dataConditionsPolicy) { p.MaxExpressions = 201 },
		"leaf budget":               func(p *dataConditionsPolicy) { p.MaxExpressions = 1 },
		"no rules":                  func(p *dataConditionsPolicy) { p.Rules = nil },
		"unsorted fields":           func(p *dataConditionsPolicy) { p.AllowedFields = []string{"name", "id"} },
		"duplicate fields":          func(p *dataConditionsPolicy) { p.AllowedFields = []string{"id", "id"} },
		"nested field":              func(p *dataConditionsPolicy) { p.Rules[0].Field = "x.y" },
		"macro field":               func(p *dataConditionsPolicy) { p.Rules[0].Field = "@input.query.x" },
		"unknown source":            func(p *dataConditionsPolicy) { p.Rules[0].Source = "scope" },
		"unknown operator":          func(p *dataConditionsPolicy) { p.Rules[0].Operator = "contains" },
		"bool ordering":             func(p *dataConditionsPolicy) { p.Rules[0].Operator = "gt" },
		"missing literal":           func(p *dataConditionsPolicy) { p.Rules[0].Value = nil },
		"number":                    func(p *dataConditionsPolicy) { p.Rules[0].Value = json.RawMessage(`123`) },
		"object":                    func(p *dataConditionsPolicy) { p.Rules[0].Value = json.RawMessage(`{}`) },
		"array":                     func(p *dataConditionsPolicy) { p.Rules[0].Value = json.RawMessage(`[]`) },
		"null":                      func(p *dataConditionsPolicy) { p.Rules[0].Value = json.RawMessage(`null`) },
		"control":                   func(p *dataConditionsPolicy) { p.Rules[0].Value = json.RawMessage(`"\u0001"`) },
		"literal extra source":      func(p *dataConditionsPolicy) { p.Rules[0].Parameter = "plant" },
		"query boolean default":     func(p *dataConditionsPolicy) { p.Rules[1].DefaultValue = json.RawMessage(`false`) },
		"query literal":             func(p *dataConditionsPolicy) { p.Rules[1].Value = json.RawMessage(`"x"`) },
		"filter source collision":   func(p *dataConditionsPolicy) { p.Rules[1].Parameter = "where" },
		"clock no format": func(p *dataConditionsPolicy) {
			p.Rules[0] = dataConditionRule{Field: "time", Operator: "lt", Source: "requestTime"}
		},
		"clock bad format": func(p *dataConditionsPolicy) {
			p.Rules[0] = dataConditionRule{Field: "time", Operator: "lt", Source: "requestTime", Format: "local"}
		},
		"unsafe status": func(p *dataConditionsPolicy) {
			p.DenialResponse = &dataConditionDenialResponse{200, json.RawMessage(`{}`)}
		},
		"denial null": func(p *dataConditionsPolicy) {
			p.DenialResponse = &dataConditionDenialResponse{404, json.RawMessage(`null`)}
		},
		"denial array": func(p *dataConditionsPolicy) {
			p.DenialResponse = &dataConditionDenialResponse{404, json.RawMessage(`[]`)}
		},
		"denial duplicates": func(p *dataConditionsPolicy) {
			p.DenialResponse = &dataConditionDenialResponse{404, json.RawMessage(`{"x":1,"x":2}`)}
		},
		"oversized denial": func(p *dataConditionsPolicy) {
			p.DenialResponse = &dataConditionDenialResponse{404, json.RawMessage(`{"x":"` + strings.Repeat("x", 4096) + `"}`)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := dataConditionTestPolicy()
			change(p)
			if _, err := resolveDataConditions(p, "plant=ok", time.Time{}); err == nil {
				t.Fatal("accepted invalid policy")
			}
		})
	}
	p := dataConditionTestPolicy()
	resolved, _ := resolveDataConditions(p, "", time.Time{})
	p.MaxFilterBytes = uint64(len(strings.Join(resolved.Clauses, " && ")))
	if _, err := resolveDataConditions(p, "", time.Time{}); err != nil {
		t.Fatal("exact byte budget rejected", err)
	}
	p.MaxFilterBytes--
	if _, err := resolveDataConditions(p, "", time.Time{}); err == nil {
		t.Fatal("generated predicate exceeded budget")
	}
}

func TestDataConditionsRootAndListDenial(t *testing.T) {
	p := dataConditionTestPolicy()
	resolved, err := resolveDataConditions(p, "plant=ok", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	root := &responseProjectionPolicy{RecordPointer: new(string)}
	items := "/rows"
	list := &responseProjectionPolicy{ListItemsPointer: &items}
	for _, row := range []string{
		`{"published":false,"plantId":"ok"}`,
		`{"published":true,"plantId":"other"}`,
		`{"published":true}`, `{"published":null,"plantId":"ok"}`,
		`{"published":"true","plantId":"ok"}`, `{"published":true,"plantId":42}`,
		`{"published":true,"plantId":{}}`,
	} {
		if err := checkDataConditions([]byte(row), root, resolved); !errors.Is(err, errDataConditionDenied) {
			t.Fatal("root not denied", row, err)
		}
		body := []byte(`{"rows":[{"published":true,"plantId":"ok"},` + row + `],"totalItems":99,"page":3}`)
		before := string(body)
		if err := checkDataConditions(body, list, resolved); !errors.Is(err, errDataConditionDenied) || string(body) != before {
			t.Fatal("list was not rejected unchanged", err, string(body))
		}
	}
	for _, body := range []string{`{"rows":[]}`, `{"rows":[{"published":true,"plantId":"ok"},{"published":true,"plantId":"ok"}]}`} {
		if err := checkDataConditions([]byte(body), list, resolved); err != nil {
			t.Fatal("valid native list rejected", err)
		}
	}
	for _, body := range []string{`null`, `[]`, `{}`, `{"rows":null}`, `{"rows":{}}`, `{"rows":[null]}`, `{"rows":[{}],"rows":[]}`, `{"rows":[{"published":false,"published":true,"plantId":"ok"}]}`} {
		if err := checkDataConditions([]byte(body), list, resolved); err == nil {
			t.Fatal("malformed list accepted", body)
		}
	}
	if got, err := resolveDataConditions(nil, "invalid%query", time.Time{}); got != nil || err != nil {
		t.Fatal("nil policy changed behavior")
	}
	if err := checkDataConditions(nil, nil, nil); err != nil || validateDataConditions(capability{}, nil) != nil {
		t.Fatal("nil policy must be no-op")
	}
	// Resolution owns scalar values; later policy/query changes cannot change the postcheck.
	p.Rules[0].Value = json.RawMessage(`false`)
	if err := checkDataConditions([]byte(`{"published":true,"plantId":"ok"}`), root, resolved); err != nil {
		t.Fatal("resolved values were not frozen", err)
	}
}

func TestDataConditionsStringAndBooleanOperators(t *testing.T) {
	for _, tc := range []struct {
		operator, actual string
		allow            bool
	}{
		{"eq", "m", true}, {"eq", "n", false}, {"ne", "n", true}, {"ne", "m", false},
		{"lt", "a", true}, {"lt", "m", false}, {"lte", "m", true}, {"lte", "n", false},
		{"gt", "n", true}, {"gt", "m", false}, {"gte", "m", true}, {"gte", "a", false},
	} {
		p := dataConditionTestPolicy()
		p.Rules = []dataConditionRule{{Field: "text", Operator: tc.operator, Source: "literal", Value: json.RawMessage(`"m"`)}}
		resolved, err := resolveDataConditions(p, "", time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		err = checkDataConditions([]byte(`{"text":"`+tc.actual+`"}`), &responseProjectionPolicy{RecordPointer: new(string)}, resolved)
		if (err == nil) != tc.allow {
			t.Fatal("string comparison mismatch", tc, err)
		}
	}
	for _, operator := range []string{"eq", "ne"} {
		p := dataConditionTestPolicy()
		p.Rules = []dataConditionRule{{Field: "flag", Operator: operator, Source: "literal", Value: json.RawMessage(`false`)}}
		resolved, err := resolveDataConditions(p, "", time.Time{})
		if err != nil || resolved.Clauses[0] != "(flag "+dataConditionOperator(operator)+" false)" {
			t.Fatal("false literal lost", resolved, err)
		}
		for _, actual := range []string{"true", "false"} {
			err := checkDataConditions([]byte(`{"flag":`+actual+`}`), &responseProjectionPolicy{RecordPointer: new(string)}, resolved)
			if (err == nil) != (operator == "eq" && actual == "false" || operator == "ne" && actual == "true") {
				t.Fatal("boolean comparison mismatch", operator, actual, err)
			}
		}
	}
}
