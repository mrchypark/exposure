package capability

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestResponseProjectionStrictObjectsAndDefaults(t *testing.T) {
	root := ""
	valid := responseProjectionPolicy{RecordPointer: &root, Fields: []string{"id", "metadata.address", "number"}, InternalScopeField: "id", QueryParameter: "choose"}
	b, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	var got responseProjectionPolicy
	if strictJSON(b, &got) != nil || got.RecordPointer == nil || *got.RecordPointer != "" {
		t.Fatal("root pointer omitted")
	}
	for _, field := range []string{"recordPointer", "fields", "internalScopeField", "queryParameter"} {
		var members map[string]json.RawMessage
		_ = json.Unmarshal(b, &members)
		members[field] = json.RawMessage("null")
		bad, _ := json.Marshal(members)
		if strictJSON(bad, &got) == nil {
			t.Fatalf("null %s admitted", field)
		}
	}
	for _, bad := range []string{`{"RecordPointer":"","fields":["id"]}`, `{"recordPointer":"","fields":["id"],"fields":["private"]}`, `{"listItemsPointer":null,"fields":["id"]}`, `{"listItemsPointer":"/rows","fields":["id"],"envelopeFields":null}`, `{"recordPointer":"","fields":["id"],"QueryParameter":"choose"}`} {
		if strictJSON([]byte(bad), &got) == nil {
			t.Fatal("ambiguous policy admitted", bad)
		}
	}
	c := nativeReadCapability()
	c.RecordScope = nil
	c.Resource = &resource{Type: "row", ID: extractor{Kind: "pathSegment", Name: "id", Format: "asciiToken"}}
	c.PathTemplate = "/rows/{id}"
	c.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "choose", Format: "text", MaxBytes: 1024}}}
	c.ResponseProjection = &valid
	if err := validateResponseProjection(c); err != nil {
		t.Fatal(err)
	}
	input := []byte(`{"id":"row1","metadata":{"address":"here","private":"secret"},"number":9007199254740993,"private":"secret"}`)
	out, err := projectResponse(input, c, "", &projectionReceipt{resourceID: "row1"})
	if err != nil || strings.Contains(string(out), "secret") || !strings.Contains(string(out), "9007199254740993") {
		t.Fatal("unsafe/rounded projection", string(out), err)
	}
	out, err = projectResponse(input, c, "choose=number", &projectionReceipt{resourceID: "row1"})
	if err != nil || string(out) != `{"number":9007199254740993}` {
		t.Fatal(string(out), err)
	}
	for _, raw := range []string{"choose=private", "choose=", "choose=id,id", "choose=metadata", "choose=*", "choose=id&choose=number"} {
		if _, err := requestedProjection(raw, c); err == nil {
			t.Fatal("invalid projection admitted", raw)
		}
	}
	if _, err := projectResponse(input, c, "", &projectionReceipt{resourceID: "other"}); err == nil {
		t.Fatal("wrong receipt resource admitted")
	}
	constant := c
	constant.Resource = &resource{ID: extractor{Kind: "constant", Value: "all"}}
	copy := valid
	copy.InternalScopeField = ""
	copy.QueryParameter = ""
	constant.ResponseProjection = &copy
	constant.Query = queryPolicy{Mode: "none"}
	if err := validateResponseProjection(constant); err != nil {
		t.Fatal(err)
	}
	if _, err := projectResponse(input, constant, "", nil); err != nil {
		t.Fatal("constant projection required scope", err)
	}
	for _, bad := range []string{`{"id":"row1","id":"other"}`, `null`, `[]`, `{"id":123}`, `{"id":"row1","metadata":"scalar"}`} {
		if _, err := projectResponse([]byte(bad), c, "", &projectionReceipt{resourceID: "row1"}); err == nil {
			t.Fatal("invalid response admitted", bad)
		}
	}
	for name, change := range map[string]func(*responseProjectionPolicy){
		"both pointers":    func(p *responseProjectionPolicy) { items := "/rows"; p.ListItemsPointer = &items },
		"no pointer":       func(p *responseProjectionPolicy) { p.RecordPointer = nil },
		"nested record":    func(p *responseProjectionPolicy) { v := "/row"; p.RecordPointer = &v },
		"duplicate fields": func(p *responseProjectionPolicy) { p.Fields = []string{"id", "id"} },
		"wildcard":         func(p *responseProjectionPolicy) { p.Fields = []string{"metadata.*"} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := valid
			change(&changed)
			bad := c
			bad.ResponseProjection = &changed
			if validateResponseProjection(bad) == nil {
				t.Fatal("bad projection admitted")
			}
		})
	}
}

func TestResponseProjectionCandidateMembership(t *testing.T) {
	c := nativeReadCapability()
	ids := nativeTestIDs(1)
	proof := &projectionReceipt{scope: nativeTestScope(ids)}
	for _, id := range []string{"", "a", "A00000000000000", "a0000000000000%", "a0000000000000_", "a99999999999999"} {
		data, _ := json.Marshal(map[string]any{"count": 1, "page": 1, "size": 1, "rows": []map[string]string{{"parent": id, "id": "row", "name": "safe"}}})
		if _, err := projectResponse(data, c, "", proof); err == nil {
			t.Fatal("invalid stored candidate admitted", id)
		}
	}
	good, _ := json.Marshal(map[string]any{"count": 1, "page": 1, "size": 1, "rows": []map[string]string{{"parent": ids[0], "id": "row", "name": "safe", "private": "secret"}}})
	out, err := projectResponse(good, c, "", proof)
	if err != nil || strings.Contains(string(out), "parent") || strings.Contains(string(out), "secret") {
		t.Fatal(string(out), err)
	}
	var envelope map[string]any
	_ = json.Unmarshal(good, &envelope)
	envelope["private"] = "secret"
	bad, _ := json.Marshal(envelope)
	if _, err := projectResponse(bad, c, "", proof); err == nil {
		t.Fatal("extra envelope field admitted")
	}
}

func TestResponseProjectionQueryParameterAndScopeCompatibility(t *testing.T) {
	c := nativeReadCapability()
	c.ResponseProjection.QueryParameter = "different"
	if validateResponseProjection(c) == nil {
		t.Fatal("different projection query names admitted")
	}
	c.ResponseProjection.QueryParameter = "select"
	if err := validateResponseProjection(c); err != nil {
		t.Fatal(err)
	}
	c.RecordScope = nil
	c.ResponseProjection.InternalScopeField = ""
	if err := validateResponseProjection(c); err != nil {
		t.Fatal("constant view projection depends on scope", err)
	}
	for _, field := range []string{"id", "name"} {
		selected, err := requestedProjection("select="+field, c)
		if err != nil || len(selected) != 1 || selected[0] != field {
			t.Fatal("independent query parameter ignored", err)
		}
	}
	c.Resource.ID.Kind = "constant"
	c.ResponseProjection.InternalScopeField = "id"
	if validateResponseProjection(c) == nil {
		t.Fatal("constant resource used as row identity proof")
	}
}

func TestResponseProjectionCommaWhitespace(t *testing.T) {
	c := visibilityCapability()
	c.ResponseProjection.Fields = []string{"conditions", "id", "name"}
	c.ResponseProjection.QueryParameter = "fields"
	selected, err := requestedProjection("fields=id%2C+name%2C+conditions", c)
	if err != nil || strings.Join(selected, ",") != "id,name,conditions" {
		t.Fatal("existing spaced comma selection rejected", selected, err)
	}
	for _, raw := range []string{"fields=id%2C+id", "fields=id%2C+na+me", "fields=conditions.+name", "fields=id%2C+"} {
		if _, err := requestedProjection(raw, c); err == nil {
			t.Fatal("invalid spaced selection admitted", raw)
		}
	}
}
