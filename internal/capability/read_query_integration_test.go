package capability

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestIntegratedMappedPlantCriteriaAnd197Budget(t *testing.T) {
	for _, count := range []int{0, 197, 198} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			c := nativeReadCapability()
			c.RecordScope.RowKey = "plant"
			c.RecordScope.AllowedFields = []string{"id", "name", "plant"}
			c.ResponseProjection.InternalScopeField = "plant"
			c.Query.Parameters = append(c.Query.Parameters, queryParam{Name: "plantId", Format: "text", MaxBytes: 256})
			c.DataConditions = &dataConditionsPolicy{FilterParameter: "where", MaxFilterBytes: 3500, MaxExpressions: 200, Rules: []dataConditionRule{{Field: "plant", Operator: "eq", Source: "query", Parameter: "plantId", DefaultValue: json.RawMessage(`""`)}}}
			ids := nativeTestIDs(1)
			p, calls, decisions := projectedReadHarness(t, c, nativeTestScope(ids), true, func(w http.ResponseWriter, r *http.Request) {
				filter := r.URL.Query().Get("where")
				predicate := `plant = "` + ids[0] + `"`
				if !strings.Contains(filter, `(plant != "" && @input.query.scope_ids ~ plant)`) || strings.Count(filter, predicate) != 1 || r.URL.Query().Get("select") != "id,name,plant" {
					t.Error("mapped criterion/scope not composed exactly once", filter)
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"count": 1, "page": 1, "size": 1, "rows": []map[string]any{{"id": "row", "name": "a", "plant": ids[0], "private": "secret"}}})
			})
			target := "/rows?plantId=" + ids[0]
			if count > 0 {
				target += "&where=" + url.QueryEscape(strings.TrimSuffix(strings.Repeat("name='a'&&", count), "&&"))
			}
			out := projectedRequest(p, target)
			if count == 198 {
				if out.Code != 422 || calls.Load() != 0 || decisions.Load() != 0 {
					t.Fatal("scope2+criteria1 did not reserve197 client leaves", out.Code)
				}
				return
			}
			if out.Code != 200 || calls.Load() != 1 || strings.Contains(out.Body.String(), "plant") || strings.Contains(out.Body.String(), "secret") {
				t.Fatal(out.Code, out.Body.String())
			}
		})
	}
}

func TestIntegratedDataConditionsNoScopeListAndFrozenClock(t *testing.T) {
	c := nativeReadCapability()
	c.RecordScope = nil
	c.ResponseProjection.InternalScopeField = ""
	c.ResponseProjection.QueryParameter = "select"
	c.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "select", Format: "text", MaxBytes: 1024}, {Name: "where", Format: "text", MaxBytes: 4096}, {Name: "page", Format: "uint"}}}
	c.DataConditions = &dataConditionsPolicy{FilterParameter: "where", AllowedFields: []string{"id", "name"}, MaxFilterBytes: 3500, MaxExpressions: 200, Rules: []dataConditionRule{{Field: "published", Operator: "eq", Source: "literal", Value: json.RawMessage("true")}, {Field: "visibleAt", Operator: "eq", Source: "requestTime", Format: "utcMillis"}}}
	p, calls, _ := projectedReadHarness(t, c, nil, true, func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		filter := query.Get("where")
		prefix := `visibleAt = "`
		_, tail, found := strings.Cut(filter, prefix)
		stamp, _, closed := strings.Cut(tail, `"`)
		if !found || !closed || !strings.Contains(filter, `(published = true)`) || !strings.Contains(filter, `(name = "a" || name = "b")`) || query.Get("select") != "id,name,published,visibleAt" {
			t.Error("invalid criteria execution plan", filter, query)
		}
		time.Sleep(10 * time.Millisecond) // A second resolution would disagree with the emitted equality.
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"count": 534, "page": 2, "size": 97, "rows": []map[string]any{{"id": "row", "name": "a", "published": true, "visibleAt": stamp, "private": "secret"}}})
	})
	out := projectedRequest(p, "/rows?page=2&where="+url.QueryEscape(`name='a'||name='b'`))
	if out.Code != 200 || calls.Load() != 1 || strings.Contains(out.Body.String(), "published") || strings.Contains(out.Body.String(), "visibleAt") || strings.Contains(out.Body.String(), "secret") || !strings.Contains(out.Body.String(), `"count":534`) {
		t.Fatal(out.Code, out.Body.String())
	}
}

func TestIntegratedRootPublication404AndNativeErrors(t *testing.T) {
	for _, mode := range []string{"visible", "unpublished", "future", "missing", "wrong-type", "native404"} {
		t.Run(mode, func(t *testing.T) {
			c := nativeReadCapability()
			c.RecordScope = nil
			c.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "select", Format: "text", MaxBytes: 1024}}}
			root := ""
			c.ResponseProjection = &responseProjectionPolicy{RecordPointer: &root, Fields: []string{"id", "name"}, QueryParameter: "select"}
			c.DataConditions = &dataConditionsPolicy{AllowedFields: []string{"id", "name"}, MaxFilterBytes: 3500, MaxExpressions: 200, Rules: []dataConditionRule{{Field: "published", Operator: "eq", Source: "literal", Value: json.RawMessage("true")}, {Field: "visibleAt", Operator: "lte", Source: "requestTime", Format: "utcMillis"}}, DenialResponse: &dataConditionDenialResponse{Status: 404, Body: json.RawMessage(`{"code":404,"message":"not found"}`)}}
			p, _, _ := projectedReadHarness(t, c, nil, true, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("select") != "id,name,published,visibleAt" {
					t.Error("criteria fields not fetched internally")
				}
				w.Header().Set("Content-Type", "application/json")
				if mode == "native404" {
					w.WriteHeader(404)
					_, _ = w.Write([]byte(`{"native":"missing"}`))
					return
				}
				row := map[string]any{"id": "row", "name": "a", "published": true, "visibleAt": "2000-01-01 00:00:00.000Z", "private": "secret"}
				switch mode {
				case "unpublished":
					row["published"] = false
				case "future":
					row["visibleAt"] = "2999-01-01 00:00:00.000Z"
				case "missing":
					delete(row, "published")
				case "wrong-type":
					row["published"] = "true"
				}
				_ = json.NewEncoder(w).Encode(row)
			})
			out := projectedRequest(p, "/rows")
			if out.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("denial lost no-store")
			}
			if mode == "visible" {
				if out.Code != 200 || strings.Contains(out.Body.String(), "published") || strings.Contains(out.Body.String(), "secret") {
					t.Fatal(out.Code, out.Body.String())
				}
			} else if mode == "native404" {
				if out.Code != 404 || out.Body.String() != `{"native":"missing"}` {
					t.Fatal("native error rewritten", out.Code, out.Body.String())
				}
			} else if out.Code != 404 || out.Body.String() != string(c.DataConditions.DenialResponse.Body) {
				t.Fatal("root criterion did not produce explicit404", out.Code, out.Body.String())
			}
		})
	}
}

func TestIntegratedListCriterionViolationDoesNotDropRows(t *testing.T) {
	c := nativeReadCapability()
	c.DataConditions = &dataConditionsPolicy{FilterParameter: "where", MaxFilterBytes: 3500, MaxExpressions: 200, Rules: []dataConditionRule{{Field: "published", Operator: "eq", Source: "literal", Value: json.RawMessage("true")}}}
	ids := nativeTestIDs(2)
	p, _, _ := projectedReadHarness(t, c, nativeTestScope(ids), true, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"count": 2, "page": 1, "size": 2, "rows": []map[string]any{{"id": "a", "name": "visible", "parent": ids[0], "published": true}, {"id": "b", "name": "private", "parent": ids[1], "published": false}}})
	})
	out := projectedRequest(p, "/rows")
	if out.Code != 502 || strings.Contains(out.Body.String(), "visible") || strings.Contains(out.Body.String(), "private") {
		t.Fatal("list was post-filtered or leaked", out.Code, out.Body.String())
	}
}

func TestIntegratedDataConditionsAdmissionAndWire(t *testing.T) {
	c := nativeReadCapability()
	c.Query.Parameters = append(c.Query.Parameters, queryParam{Name: "plantId", Format: "text", MaxBytes: 64})
	c.DataConditions = &dataConditionsPolicy{FilterParameter: "where", MaxFilterBytes: 3500, MaxExpressions: 200, Rules: []dataConditionRule{{Field: "parent", Operator: "eq", Source: "query", Parameter: "plantId", DefaultValue: json.RawMessage(`""`)}}}
	if err := validateCapability(c); err != nil {
		t.Fatal("explicit mapped ordinary parameter rejected", err)
	}
	c.RecordScope.ContextParameters = []string{"plantId"}
	if validateCapability(c) == nil {
		t.Fatal("legacy blanket context role admitted")
	}
	c.RecordScope.ContextParameters = nil
	b, _ := json.Marshal(c)
	var members map[string]json.RawMessage
	_ = json.Unmarshal(b, &members)
	members["dataConditions"] = json.RawMessage("null")
	nullPolicy, _ := json.Marshal(members)
	for _, bad := range []string{strings.Replace(string(b), `"dataConditions":{`, `"DataConditions":{`, 1), string(nullPolicy)} {
		var got capability
		if strictJSON([]byte(bad), &got) == nil {
			t.Fatal("ambiguous criteria policy admitted")
		}
	}
	original := capabilityDigest(c)
	c.DataConditions.Rules[0].Field = "id"
	if capabilityDigest(c) == original {
		t.Fatal("data criteria not digest-bound")
	}
}
