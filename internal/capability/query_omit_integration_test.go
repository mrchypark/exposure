package capability

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func queryOmitCapability() capability {
	c := nativeReadCapability()
	c.Query.Parameters = append(c.Query.Parameters, queryParam{Name: "routingHint", Format: "text", MaxBytes: 32, OmitFromUpstream: true})
	return c
}

func TestQueryOmitReceiptBindingAndNativeRequest(t *testing.T) {
	c := queryOmitCapability()
	ids := nativeTestIDs(1)
	p, calls, decisions := projectedReadHarness(t, c, nativeTestScope(ids), true, func(w http.ResponseWriter, r *http.Request) {
		want := url.Values{
			"scope_ids": {"|" + ids[0] + "|"},
			"where":     {`(parent != "" && @input.query.scope_ids ~ parent) && (name = "visible")`},
			"order":     {"-name"}, "select": {"id,name,parent"}, "page": {"2"}, "size": {"7"},
		}
		if !reflect.DeepEqual(r.URL.Query(), want) {
			t.Errorf("private backend query lost its plan or retained the hint: got %v, want %v", r.URL.Query(), want)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"count": 8, "page": 2, "size": 7, "rows": []map[string]string{{"id": "row", "name": "visible", "parent": ids[0]}}})
	})

	client := *p.http
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	var queries []string
	var firstDigest string
	client.Transport = mutationRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v2/http-capabilities/decide" {
			return transport.RoundTrip(r)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		if err := r.Body.Close(); err != nil {
			return nil, err
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var input struct {
			Query  string `json:"canonicalQuery"`
			Digest string `json:"canonicalQueryDigest"`
		}
		if err := json.Unmarshal(body, &input); err != nil {
			return nil, err
		}
		queries = append(queries, input.Query)
		if input.Digest != shaText(input.Query) {
			t.Error("Grant query digest does not bind its complete canonical query")
		}
		response, err := transport.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		receipt, err := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if len(queries) == 1 {
			firstDigest = input.Digest
		} else {
			// Replay only the old query binding; fresh nonce/expiry cannot mask a lost hint binding.
			var replay map[string]json.RawMessage
			if err := json.Unmarshal(receipt, &replay); err != nil {
				return nil, err
			}
			replay["canonicalQueryDigest"], err = json.Marshal(firstDigest)
			if err != nil {
				return nil, err
			}
			receipt, err = json.Marshal(replay)
			if err != nil {
				return nil, err
			}
		}
		response.Body = io.NopCloser(bytes.NewReader(receipt))
		response.ContentLength = int64(len(receipt))
		response.Header.Set("Content-Length", strconv.Itoa(len(receipt)))
		return response, nil
	})
	p.http = &client

	const raw = "select=name%2Cid&page=2&routingHint=alpha&order=-name&size=7&where=name%3D%27visible%27"
	const canonical = "order=-name&page=2&routingHint=alpha&select=name%2Cid&size=7&where=name%3D%27visible%27"
	out := projectedRequest(p, "/rows?"+raw)
	if out.Code != http.StatusOK || calls.Load() != 1 || decisions.Load() != 1 || !reflect.DeepEqual(queries, []string{canonical}) {
		t.Fatalf("full original query was not authorized once: status=%d backend=%d decisions=%d queries=%v body=%s", out.Code, calls.Load(), decisions.Load(), queries, out.Body)
	}
	if strings.Contains(out.Body.String(), "parent") || !strings.Contains(out.Body.String(), `"name":"visible"`) {
		t.Fatal("response projection changed", out.Body.String())
	}

	changed := strings.Replace(raw, "routingHint=alpha", "routingHint=beta", 1)
	out = projectedRequest(p, "/rows?"+changed)
	if out.Code != http.StatusBadGateway || calls.Load() != 1 || decisions.Load() != 2 || !reflect.DeepEqual(queries, []string{canonical, strings.Replace(canonical, "routingHint=alpha", "routingHint=beta", 1)}) {
		t.Fatalf("old hint receipt was accepted or original query was stripped: status=%d backend=%d decisions=%d queries=%v", out.Code, calls.Load(), decisions.Load(), queries)
	}

	for _, hint := range []string{
		"routingHint=alpha&routingHint=beta",
		"RoutingHint=alpha",
		"%72outingHint=alpha",
		"routingHint=alpha&%72outingHint=beta",
		"routingHint=" + strings.Repeat("x", 33),
	} {
		t.Run(hint, func(t *testing.T) {
			out := projectedRequest(p, "/rows?"+strings.Replace(raw, "routingHint=alpha", hint, 1))
			if out.Code != http.StatusUnprocessableEntity || calls.Load() != 1 || decisions.Load() != 2 {
				t.Fatalf("invalid omitted hint reached Grant/backend: status=%d backend=%d decisions=%d", out.Code, calls.Load(), decisions.Load())
			}
		})
	}
}

func TestQueryOmitAdmissionBoundaries(t *testing.T) {
	c := queryOmitCapability()
	if err := validateCapability(c); err != nil {
		t.Fatal("valid optional bounded hint rejected", err)
	}
	for name, change := range map[string]func(*capability){
		"required":  func(c *capability) { c.Query.Parameters[len(c.Query.Parameters)-1].Required = true },
		"repeated":  func(c *capability) { c.Query.Parameters[len(c.Query.Parameters)-1].Repeated = true },
		"unbounded": func(c *capability) { c.Query.Parameters[len(c.Query.Parameters)-1].MaxBytes = 0 },
		"duplicate": func(c *capability) {
			c.Query.Parameters = append(c.Query.Parameters, c.Query.Parameters[len(c.Query.Parameters)-1])
		},
		"case alias": func(c *capability) {
			alias := c.Query.Parameters[len(c.Query.Parameters)-1]
			alias.Name = "RoutingHint"
			c.Query.Parameters = append(c.Query.Parameters, alias)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := queryOmitCapability()
			change(&c)
			if validateCapability(c) == nil {
				t.Fatal("invalid hint declaration admitted")
			}
		})
	}

	base := nativeReadCapability()
	for role, name := range map[string]string{
		"filter":     base.RecordScope.FilterParameter,
		"sort":       base.RecordScope.SortParameter,
		"carrier":    base.RecordScope.ScopeParameter,
		"projection": projectionParameter(base),
		"page":       base.RecordScope.Pagination.PageParameter,
	} {
		t.Run("reserved "+role, func(t *testing.T) {
			c := nativeReadCapability()
			found := false
			for i := range c.Query.Parameters {
				if c.Query.Parameters[i].Name == name {
					c.Query.Parameters[i].OmitFromUpstream = true
					found = true
				}
			}
			if !found {
				c.Query.Parameters = append(c.Query.Parameters, queryParam{Name: name, Format: "text", MaxBytes: 32, OmitFromUpstream: true})
			}
			if validateCapability(c) == nil {
				t.Fatal("reserved query role was allowed to disappear", role)
			}
		})
	}
	t.Run("reserved criterion source", func(t *testing.T) {
		c := nativeReadCapability()
		c.Query.Parameters = append(c.Query.Parameters, queryParam{Name: "contextTag", Format: "text", MaxBytes: 32})
		c.DataConditions = &dataConditionsPolicy{FilterParameter: c.RecordScope.FilterParameter, MaxFilterBytes: 3500, MaxExpressions: 200, Rules: []dataConditionRule{{Field: "name", Operator: "eq", Source: "query", Parameter: "contextTag", DefaultValue: json.RawMessage(`""`)}}}
		if err := validateCapability(c); err != nil {
			t.Fatal("ordinary criterion source rejected", err)
		}
		c.Query.Parameters[len(c.Query.Parameters)-1].OmitFromUpstream = true
		if validateCapability(c) == nil {
			t.Fatal("criterion source admitted as an omitted no-op hint")
		}
	})

	wire, err := json.Marshal(queryParam{Name: "routingHint", Format: "text", MaxBytes: 32, Repeated: true, OmitFromUpstream: true})
	if err != nil || string(wire) != `{"name":"routingHint","format":"text","required":false,"maxBytes":32,"repeated":true,"omitFromUpstream":true}` {
		t.Fatal("omitFromUpstream must be last in typed query wire", string(wire), err)
	}
	legacy, err := json.Marshal(queryParam{Name: "routingHint", Format: "text", MaxBytes: 32})
	if err != nil || string(legacy) != `{"name":"routingHint","format":"text","required":false,"maxBytes":32}` {
		t.Fatal("old false default changed query wire", string(legacy), err)
	}
	oldDigest := capabilityDigest(c)
	c.Query.Parameters[len(c.Query.Parameters)-1].OmitFromUpstream = false
	if capabilityDigest(c) == oldDigest {
		t.Fatal("omission metadata is not contract-digest-bound")
	}
}
