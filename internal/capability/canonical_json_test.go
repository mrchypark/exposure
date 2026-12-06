package capability

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCanonicalJSONUnicodeEscapePairs(t *testing.T) {
	for _, value := range []string{"&<>", "\u2028", "\u2029", `\u2028`, `\u2029`, `\\u2028`, "\\\u2028", "&<>\u2028\u2029\\u2028"} {
		typed, err := typedCatalogJSON(value)
		if err != nil {
			t.Fatal(err)
		}
		contract, err := contractJSON(value)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		if json.Unmarshal(contract, &got) != nil || got != value {
			t.Fatalf("escape pair corrupted %q -> %s", value, contract)
		}
		if strings.Contains(value, "\u2028") && !bytes.Contains(contract, []byte("\u2028")) {
			t.Fatal("contract retained separator escape")
		}
		if strings.Contains(value, "\u2029") && !bytes.Contains(contract, []byte("\u2029")) {
			t.Fatal("contract retained separator escape")
		}
		if strings.Contains(string(typed), `\u0026`) || strings.Contains(string(contract), `\u003c`) {
			t.Fatal("HTML escaping enabled")
		}
	}
	if typed, _ := typedCatalogJSON("\u2028"); string(typed) != `"\u2028"` {
		t.Fatal("typed catalog separator convention changed", string(typed))
	}
	if contract, _ := contractJSON(`\u2028`); string(contract) != `"\\u2028"` {
		t.Fatal("literal backslash-u converted", string(contract))
	}
}

func canonicalCriteriaFixture(rawValue, rawDefault, rawBody json.RawMessage) capability {
	c := nativeReadCapability()
	c.RecordScope = nil
	c.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "pick", Format: "text", MaxBytes: 1024}, {Name: "hint", Format: "text", MaxBytes: 256}}}
	root := ""
	c.ResponseProjection = &responseProjectionPolicy{RecordPointer: &root, Fields: []string{"id", "name"}, QueryParameter: "pick"}
	c.DataConditions = &dataConditionsPolicy{AllowedFields: []string{"id", "name"}, MaxFilterBytes: 3500, MaxExpressions: 200, Rules: []dataConditionRule{{Field: "label", Operator: "eq", Source: "literal", Value: rawValue}, {Field: "group", Operator: "eq", Source: "query", Parameter: "hint", DefaultValue: rawDefault}}, DenialResponse: &dataConditionDenialResponse{Status: 404, Body: rawBody}}
	return c
}
func TestNewMetadataCanonicalHTTPRoundTrip(t *testing.T) {
	values := []string{"plain", "&", "<", ">", "\u2028", "\u2029", `\u2028`, `\u2029`, `\u0026`, "&<>\u2028\u2029\\u2028"}
	for _, value := range values {
		t.Run(value, func(t *testing.T) {
			raw, _ := json.Marshal(value)
			body := json.RawMessage(`{"z":"last","large":9007199254740993,"a":` + string(raw) + `}`)
			c := canonicalCriteriaFixture(raw, raw, body)
			if err := validateCapability(c); err != nil {
				t.Fatal("valid new scalar metadata rejected", err)
			}
			original := bytes.Clone(c.DataConditions.DenialResponse.Body)
			c.ContractDigest = capabilityDigest(c)
			cat := organizationPolicyCatalog(c)
			digest := cat.CatalogDigest
			if c.ContractDigest == "" || digest == "" {
				t.Fatal("canonicalization failed")
			}
			for _, htmlEscaping := range []bool{true, false} {
				recorder := httptest.NewRecorder()
				recorder.Header().Set("Content-Type", "application/json")
				encoder := json.NewEncoder(recorder)
				encoder.SetEscapeHTML(htmlEscaping)
				if err := encoder.Encode(cat); err != nil {
					t.Fatal(err)
				}
				var received catalog
				if strictJSON(recorder.Body.Bytes(), &received) != nil {
					t.Fatal("HTTP catalog decode failed")
				}
				if catalogDigest(&received) != digest || capabilityDigest(received.Capabilities[0]) != c.ContractDigest {
					t.Fatal("HTTP escaping changed semantic metadata digest", value, htmlEscaping)
				}
			}
			if !bytes.Equal(original, c.DataConditions.DenialResponse.Body) {
				t.Fatal("digest normalization mutated active metadata")
			}
			normalized, err := canonicalCapabilityMetadata(c)
			if err != nil {
				t.Fatal(err)
			}
			canonicalValue, err := typedCatalogJSON(value)
			if err != nil {
				t.Fatal(err)
			}
			wantBody := `{"a":` + string(canonicalValue) + `,"large":9007199254740993,"z":"last"}`
			if string(normalized.DataConditions.DenialResponse.Body) != wantBody {
				t.Fatal("raw denial order/large integer changed", string(normalized.DataConditions.DenialResponse.Body))
			}
			reversed := c
			policy := *c.DataConditions
			denial := *policy.DenialResponse
			denial.Body = json.RawMessage(wantBody)
			policy.DenialResponse = &denial
			reversed.DataConditions = &policy
			other := organizationPolicyCatalog(reversed)
			if catalogDigest(other) != digest || capabilityDigest(reversed) != c.ContractDigest {
				t.Fatal("raw key order changed digest")
			}
		})
	}
}
func mustTypedJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := typedCatalogJSON(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCanonicalMutationMetadataAndProjectionFallback(t *testing.T) {
	c := nativeReadCapability()
	c.RecordScope.ProjectionParameter = ""
	c.ResponseProjection.QueryParameter = "select"
	if err := validateCapability(c); err != nil {
		t.Fatal("projection-level-only role rejected", err)
	}
	p, _, _ := projectedReadHarness(t, c, nativeTestScope(nativeTestIDs(1)), true, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("select") != "id,name,parent" {
			t.Error("effective projection role not used")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count":0,"page":1,"size":1,"rows":[]}`))
	})
	if out := projectedRequest(p, "/rows"); out.Code != 200 {
		t.Fatal(out.Code, out.Body.String())
	}
	c.ResponseProjection.QueryParameter = "other"
	if validateCapability(c) == nil {
		t.Fatal("undeclared role fallback admitted")
	}
	mutation, fields, binding := pepMutationFixture("PATCH")
	action := "object.mutate"
	mutation.Version = 1
	mutation.ActionID = &action
	mutation.Response = responsePolicy{MaxBytes: 4096, Redirects: "deny"}
	mutation.Resource.ID.Format = "asciiToken"
	mutation.Request.FieldConstraints = fields
	mutation.Request.ScopeBinding = binding
	fields.Domain = "domain&<>\u2028\u2029\\u2028"
	binding.Domain = fields.Domain
	binding.LookupQuery = "a=%26%3C%3E&b=literal"
	mutation.ContractDigest = capabilityDigest(mutation)
	if err := validateCapability(mutation); err != nil {
		t.Fatal("valid native lookup/domain metadata rejected", err)
	}
	mutation.ContractDigest = capabilityDigest(mutation)
	cat := organizationPolicyCatalog(mutation)
	b, _ := json.Marshal(cat)
	var got catalog
	if strictJSON(b, &got) != nil || catalogDigest(&got) != cat.CatalogDigest || capabilityDigest(got.Capabilities[0]) != mutation.ContractDigest {
		t.Fatal("mutation metadata HTTP digest drift")
	}
	if strings.Contains(string(mustTypedJSON(t, mutation)), `\u0026`) {
		t.Fatal("fixed native query still HTML escaped")
	}
	// Existing omitted-policy catalog/contract golden vectors remain authoritative.
	loadFixtureCatalog(t)
}

func TestRawMetadataCanonicalHTTPAndNativeCriteria(t *testing.T) {
	value := "a&<>\u2028\u2029\\u2028"
	raw, _ := json.Marshal(value)
	body := json.RawMessage(`{"z":"end","large":9007199254740993,"a":` + string(raw) + `}`)
	c := canonicalCriteriaFixture(raw, raw, body)
	c.Query.Parameters = append(c.Query.Parameters, queryParam{Name: "where", Format: "text", MaxBytes: 4096})
	rows := "/rows"
	c.ResponseProjection.RecordPointer = nil
	c.ResponseProjection.ListItemsPointer = &rows
	c.ResponseProjection.EnvelopeFields = []string{"count", "page", "rows", "size"}
	c.DataConditions.FilterParameter = "where"
	p, calls, _ := projectedReadHarness(t, c, nil, true, func(w http.ResponseWriter, r *http.Request) {
		filter := r.URL.Query().Get("where")
		if !strings.Contains(filter, "label = "+quoteFilterText(value)) || !strings.Contains(filter, "group = "+quoteFilterText(value)) {
			t.Error("native criteria changed after HTML-escaped catalog HTTP roundtrip", filter)
		}
		if r.URL.Query().Get("pick") != "group,id,label,name" {
			t.Error("raw metadata internal fields missing")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"count": 1, "page": 1, "size": 1, "rows": []map[string]any{{"id": "row", "name": "safe", "label": value, "group": value, "private": "hidden"}}})
	})
	out := projectedRequest(p, "/rows")
	if out.Code != 200 || calls.Load() != 1 || strings.Contains(out.Body.String(), "hidden") || strings.Contains(out.Body.String(), "label") {
		t.Fatal("actual HTTP metadata/criteria qualification failed", out.Code, out.Body.String())
	}
	for _, bad := range []json.RawMessage{json.RawMessage("null"), json.RawMessage(`{"x":1,"x":2}`), json.RawMessage{'"', 0xff, '"'}} {
		if _, err := canonicalMetadataValue(bad); err == nil {
			t.Fatal("invalid raw metadata normalized instead of rejected")
		}
	}
}

// A byte-level protocol vector, not an assertion about the active JSON engine.
func TestNewRawMetadataTypedSeparatorBytes(t *testing.T) {
	for _, input := range []json.RawMessage{
		json.RawMessage(`{"z":9007199254740993,"a":"&<>\u2028\u2029\\u2028"}`),
		json.RawMessage("{\"a\":\"&<>\u2028\u2029\\\\u2028\",\"z\":9007199254740993}"),
	} {
		normalized, err := canonicalMetadataValue(input)
		const expected = `{"a":"&<>\u2028\u2029\\u2028","z":9007199254740993}`
		if err != nil || string(normalized) != expected {
			t.Fatalf("new raw typed bytes: %s (%v)", normalized, err)
		}
		embedded, err := typedCatalogJSON(struct {
			Body json.RawMessage `json:"body"`
		}{normalized})
		const expectedEmbedded = `{"body":{"a":"&<>\u2028\u2029\\u2028","z":9007199254740993}}`
		if err != nil || string(embedded) != expectedEmbedded {
			t.Fatalf("typed embedded bytes: %s (%v)", embedded, err)
		}
		// Contract canonicalization normally semantic-decodes typed bytes first.
		var semantic any
		if strictJSON(embedded, &semantic) != nil {
			t.Fatal("bad typed bytes")
		}
		contract, err := contractJSON(semantic)
		expectedContract := "{\"body\":{\"a\":\"&<>\u2028\u2029\\\\u2028\",\"z\":9007199254740993}}"
		if err != nil || string(contract) != expectedContract {
			t.Fatalf("contract bytes: %s (%v)", contract, err)
		}
	}
}
