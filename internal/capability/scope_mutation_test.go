package capability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func pepMutationFixture(method string) (capability, *fieldConstraintsPolicy, *scopeBindingPolicy) {
	c := capability{CapabilityID: "mutate-" + method, Enabled: true, AccessMode: "authorized", Method: method, PathTemplate: "/objects/{key}", Query: queryPolicy{Mode: "none"}, Resource: &resource{Type: "scope", ID: extractor{Kind: "constant", Value: "all"}}, Request: requestPolicy{Body: "json", MaxBytes: 4096, Authorization: "service-token"}, RecordScope: &recordScopePolicy{Mutation: true, Transport: pepMutationTransport, Grammar: "json", RowKey: "parent", MaxIDs: 5000, AllowedFields: []string{"parent"}, TokenLength: 4, TokenFormat: "lowerAsciiAlnum"}}
	fields := &fieldConstraintsPolicy{AllowedFields: []string{"conditions", "name"}, Domain: "objects"}
	binding := &scopeBindingPolicy{Source: "lookup", Domain: "objects", IdentityField: "id", ParentField: "parent", PathVariable: "key", LookupPathTemplate: "/metadata/{key}", LookupQuery: "fields=id%2Cparent", MaxLookupBytes: 1024, Invariants: scopeBindingInvariants{true, true, true}}
	if method == http.MethodPost {
		c.PathTemplate = "/objects"
		fields.AllowedFields = []string{"conditions", "name", "parent"}
		fields.RequiredFields = []string{"parent"}
		binding.Source, binding.PathVariable, binding.LookupPathTemplate, binding.LookupQuery, binding.MaxLookupBytes = "body", "", "", "", 0
	}
	if method == http.MethodDelete {
		c.Request.Body, c.Request.MaxBytes = "none", 0
		fields.AllowedFields = []string{}
	}
	return c, fields, binding
}

func pepMutationScope(ids ...string) *recordScope {
	return &recordScope{IDs: ids, Digest: scopeIDsDigest(ids)}
}

var pepMutationNow = time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

func TestPEPMutationValidNeighbors(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			c, fields, binding := pepMutationFixture(method)
			body := []byte(" {\"name\":\"renamed\",\"conditions\":{\"native\":[1,true,null]}} \n")
			if method == http.MethodPost {
				body = []byte(" {\"parent\":\"aaaa\",\"name\":\"new\",\"conditions\":[]} \n")
			}
			if method == http.MethodDelete {
				body = nil
			}
			original := bytes.Clone(body)
			calls := 0
			lookup := func(ctx context.Context, p, query string, max uint64) (io.ReadCloser, error) {
				calls++
				if p != "/metadata/zzzz" || query != "fields=id%2Cparent" || max != 1024 {
					t.Fatalf("lookup arguments: %q %q %d", p, query, max)
				}
				return io.NopCloser(strings.NewReader(`{"id":"zzzz","parent":"aaaa","extra":12345678901234567890}`)), nil
			}
			proof, err := prepareScopeMutation(context.Background(), c, fields, binding, body, map[string]string{"key": "zzzz"}, pepMutationScope("aaaa", "bbbb"), pepMutationNow.Add(time.Second), lookup, func() time.Time { return pepMutationNow })
			if err != nil || proof.Parent != "aaaa" || !bytes.Equal(body, original) {
				t.Fatalf("proof=%+v err=%v body changed=%v", proof, err, !bytes.Equal(body, original))
			}
			wantCalls, wantID := 1, "zzzz"
			if method == http.MethodPost {
				wantCalls, wantID = 0, ""
			}
			if calls != wantCalls || proof.Identity != wantID {
				t.Fatalf("lookup count=%d proof=%+v", calls, proof)
			}
		})
	}
}

func TestPEPMutationRejectsInvalidFieldsBeforeLookup(t *testing.T) {
	for _, body := range []string{
		`{"name":"first","name":"second"}`, `{"na\u006de":"first","name":"second"}`,
		`{"conditions":{"x":1,"x":2}}`, `{"name+":"x"}`, `{"name:lower":"x"}`, `{"name.x":1}`,
		`{"Name":"x"}`, `{"unknown":1}`, `{"parent":"aaaa"}`, `{"id":"zzzz"}`,
		`null`, `[]`, `"name"`, `{"name":"x"} {}`, `{"name":`, "{\"name\":\"\xff\"}",
	} {
		t.Run(body, func(t *testing.T) {
			c, fields, binding := pepMutationFixture(http.MethodPatch)
			calls := 0
			lookup := func(context.Context, string, string, uint64) (io.ReadCloser, error) { calls++; return nil, nil }
			proof, err := prepareScopeMutation(context.Background(), c, fields, binding, []byte(body), map[string]string{"key": "zzzz"}, pepMutationScope("aaaa"), pepMutationNow.Add(time.Second), lookup, func() time.Time { return pepMutationNow })
			if err == nil || proof != nil || calls != 0 {
				t.Fatalf("proof=%+v err=%v calls=%d", proof, err, calls)
			}
		})
	}
	c, fields, binding := pepMutationFixture(http.MethodPost)
	for _, body := range []string{`{"id":"zzzz","parent":"aaaa"}`, `{"parent":""}`, `{"parent":"bbbb"}`, `{"parent":null}`, `{"parent":[]}`, `{}`, `{"parent":"AAAA"}`, `{"parent":"aaa"}`, `{"parent":"aaa%"}`} {
		if proof, err := prepareScopeMutation(context.Background(), c, fields, binding, []byte(body), nil, pepMutationScope("aaaa"), pepMutationNow.Add(time.Second), nil, func() time.Time { return pepMutationNow }); err == nil || proof != nil {
			t.Fatalf("accepted create %s: %+v", body, proof)
		}
	}
}

func TestPEPMutationLookupProofDenials(t *testing.T) {
	for _, data := range []string{
		`{"id":"xxxx","parent":"aaaa"}`, `{"id":"zzzz","parent":"bbbb"}`,
		`{"id":"zzzz","parent":""}`, `{"id":"zzzz","parent":null}`, `{"id":"zzzz","parent":[]}`,
		`{"id":"zzzz","parent":"AAAA"}`, `{"id":"zzzz","parent":"aaa"}`, `{"id":"zzzz","parent":"aaa_"}`,
		`{"id":"zzzz"}`, `{"parent":"aaaa"}`, `{"id":null,"parent":"aaaa"}`,
		`{"id":"zzzz","parent":"aaaa","parent":"bbbb"}`, `{"id":"zzzz","parent":"aaaa","extra":{"x":1,"x":2}}`,
		`null`, `[]`, `{"id":"zzzz","parent":"aaaa"} {}`, `broken`,
	} {
		t.Run(data, func(t *testing.T) {
			c, fields, binding := pepMutationFixture(http.MethodPatch)
			reader := &mutationTrackedReader{Reader: strings.NewReader(data)}
			calls := 0
			lookup := func(context.Context, string, string, uint64) (io.ReadCloser, error) { calls++; return reader, nil }
			proof, err := prepareScopeMutation(context.Background(), c, fields, binding, []byte(`{}`), map[string]string{"key": "zzzz"}, pepMutationScope("aaaa"), pepMutationNow.Add(time.Second), lookup, func() time.Time { return pepMutationNow })
			if err == nil || proof != nil || calls != 1 || !reader.closed {
				t.Fatalf("proof=%+v err=%v calls=%d closed=%v", proof, err, calls, reader.closed)
			}
		})
	}
}

type mutationTrackedReader struct {
	io.Reader
	closed   bool
	read     int
	closeErr error
}

func (r *mutationTrackedReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	r.read += n
	return n, err
}
func (r *mutationTrackedReader) Close() error { r.closed = true; return r.closeErr }

func TestPEPMutationLookupBoundsAndErrors(t *testing.T) {
	data := `{"id":"zzzz","parent":"aaaa"}`
	for _, extra := range []int{0, 1, 1024} {
		c, fields, binding := pepMutationFixture(http.MethodDelete)
		binding.MaxLookupBytes = uint64(len(data))
		reader := &mutationTrackedReader{Reader: strings.NewReader(data + strings.Repeat(" ", extra))}
		lookup := func(context.Context, string, string, uint64) (io.ReadCloser, error) { return reader, nil }
		_, err := prepareScopeMutation(context.Background(), c, fields, binding, nil, map[string]string{"key": "zzzz"}, pepMutationScope("aaaa"), pepMutationNow.Add(time.Second), lookup, func() time.Time { return pepMutationNow })
		if (err != nil) != (extra > 0) || !reader.closed || reader.read > len(data)+1 {
			t.Fatalf("extra=%d err=%v reader=%+v", extra, err, reader)
		}
	}
	for _, scenario := range []string{"lookup", "close", "read", "nil body"} {
		t.Run(scenario, func(t *testing.T) {
			c, fields, binding := pepMutationFixture(http.MethodPatch)
			reader := &mutationTrackedReader{Reader: strings.NewReader(data)}
			if scenario == "close" {
				reader.closeErr = errors.New("close failed")
			}
			if scenario == "read" {
				reader.Reader = mutationErrorReader{}
			}
			lookup := func(context.Context, string, string, uint64) (io.ReadCloser, error) {
				if scenario == "lookup" {
					return reader, errors.New("lookup failed")
				}
				if scenario == "nil body" {
					return nil, nil
				}
				return reader, nil
			}
			proof, err := prepareScopeMutation(context.Background(), c, fields, binding, []byte(`{}`), map[string]string{"key": "zzzz"}, pepMutationScope("aaaa"), pepMutationNow.Add(time.Second), lookup, func() time.Time { return pepMutationNow })
			if err == nil || proof != nil || scenario != "nil body" && !reader.closed {
				t.Fatalf("err=%v proof=%+v reader=%+v", err, proof, reader)
			}
		})
	}
}

type mutationErrorReader struct{}

func (mutationErrorReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestPEPMutationLeaseAndScope(t *testing.T) {
	for _, scenario := range []string{"expired", "expiry before lookup", "expiry after lookup", "expiry before return", "canceled after lookup", "canceled", "nil clock", "zero lease", "empty scope", "nil scope", "bad digest", "unsorted", "duplicate", "bad token", "too many", "scope bytes", "invalid identity", "missing lookup"} {
		t.Run(scenario, func(t *testing.T) {
			c, fields, binding := pepMutationFixture(http.MethodPatch)
			scope := pepMutationScope("aaaa", "bbbb")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			until := pepMutationNow.Add(time.Second)
			clockCalls := 0
			now := func() time.Time {
				clockCalls++
				if scenario == "expiry before lookup" && clockCalls >= 2 || scenario == "expiry after lookup" && clockCalls >= 3 || scenario == "expiry before return" && clockCalls >= 4 {
					return until
				}
				return pepMutationNow
			}
			variables := map[string]string{"key": "zzzz"}
			calls := 0
			var lookup mutationLookup = func(context.Context, string, string, uint64) (io.ReadCloser, error) {
				calls++
				if scenario == "canceled after lookup" {
					cancel()
				}
				return io.NopCloser(strings.NewReader(`{"id":"zzzz","parent":"aaaa"}`)), nil
			}
			switch scenario {
			case "expired":
				until = pepMutationNow
			case "canceled":
				cancel()
			case "nil clock":
				now = nil
			case "zero lease":
				until = time.Time{}
			case "empty scope":
				scope = pepMutationScope()
			case "nil scope":
				scope = nil
			case "bad digest":
				scope.Digest = "bad"
			case "unsorted":
				scope = pepMutationScope("bbbb", "aaaa")
			case "duplicate":
				scope = pepMutationScope("aaaa", "aaaa")
			case "bad token":
				scope = pepMutationScope("AAA_")
			case "too many":
				scope = pepMutationScope(make([]string, 5001)...)
			case "scope bytes":
				c.RecordScope.TokenLength = 256
				ids := make([]string, 200)
				for i := range ids {
					ids[i] = fmt.Sprintf("%0256d", i)
				}
				scope = pepMutationScope(ids...)
			case "invalid identity":
				variables["key"] = "../x"
			case "missing lookup":
				lookup = nil
			}
			proof, err := prepareScopeMutation(ctx, c, fields, binding, []byte(`{}`), variables, scope, until, lookup, now)
			wantCalls := 0
			if scenario == "expiry after lookup" || scenario == "expiry before return" || scenario == "canceled after lookup" {
				wantCalls = 1
			}
			if err == nil || proof != nil || calls != wantCalls {
				t.Fatalf("err=%v proof=%+v calls=%d want=%d", err, proof, calls, wantCalls)
			}
		})
	}
	// Proxy calls this again immediately before write, even after a valid proof.
	if checkMutationLease(pepMutationNow, func() time.Time { return pepMutationNow }) == nil {
		t.Fatal("lease equality accepted")
	}
}

func TestPEPMutationPolicyFailures(t *testing.T) {
	changes := map[string]func(*capability, *fieldConstraintsPolicy, *scopeBindingPolicy){
		"missing invariant": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.Invariants.ParentImmutableInDomain = false
		},
		"caller IDs invariant": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.Invariants.ServerAssignedIdentityInDomain = false
		},
		"other writers": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.Invariants.PEPOnlyUntrustedWriters = false
		},
		"identity write": func(_ *capability, f *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			f.AllowedFields = []string{"id", "name"}
		},
		"parent write": func(_ *capability, f *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			f.AllowedFields = []string{"name", "parent"}
		},
		"modifier": func(_ *capability, f *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			f.AllowedFields = []string{"name+"}
		},
		"unsorted fields": func(_ *capability, f *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			f.AllowedFields = []string{"name", "conditions"}
		},
		"duplicate fields": func(_ *capability, f *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			f.AllowedFields = []string{"name", "name"}
		},
		"required missing": func(_ *capability, f *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			f.RequiredFields = []string{"other"}
		},
		"too many fields": func(_ *capability, f *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			f.AllowedFields = make([]string, 129)
		},
		"wrong source":   func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) { b.Source = "body" },
		"missing domain": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) { b.Domain = "" },
		"same field":     func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) { b.IdentityField = b.ParentField },
		"lookup bound":   func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) { b.MaxLookupBytes = 1<<20 + 1 },
		"lookup zero":    func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) { b.MaxLookupBytes = 0 },
		"foreign origin": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.LookupPathTemplate = "https://elsewhere/{key}"
		},
		"network path": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.LookupPathTemplate = "//elsewhere/{key}"
		},
		"traversal": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.LookupPathTemplate = "/x/../{key}"
		},
		"encoded path": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.LookupPathTemplate = "/x/%2e/{key}"
		},
		"query path": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.LookupPathTemplate = "/x/{key}?x=y"
		},
		"embedded variable": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.LookupPathTemplate = "/x/prefix{key}"
		},
		"extra variable": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.LookupPathTemplate = "/{other}/{key}"
		},
		"missing request variable": func(c *capability, _ *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			c.PathTemplate = "/objects/{other}"
		},
		"query template": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.LookupQuery = "fields=%7Bclient%7D"
		},
		"query duplicate": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.LookupQuery = "fields=a&fields=b"
		},
		"query noncanonical": func(_ *capability, _ *fieldConstraintsPolicy, b *scopeBindingPolicy) {
			b.LookupQuery = "fields=id,parent"
		},
		"client query": func(c *capability, _ *fieldConstraintsPolicy, _ *scopeBindingPolicy) { c.Query.Mode = "exact" },
		"backend context": func(c *capability, _ *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			c.RecordScope.ScopeHeader = "X-Authz-Scope"
		},
		"native carrier": func(c *capability, _ *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			c.RecordScope.ScopeParameter = "scope"
		},
		"native budget": func(c *capability, _ *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			c.RecordScope.MaxExpressions = 200
		},
		"unbounded scope": func(c *capability, _ *fieldConstraintsPolicy, _ *scopeBindingPolicy) { c.RecordScope.MaxIDs = 0 },
		"wide token":      func(c *capability, _ *fieldConstraintsPolicy, _ *scopeBindingPolicy) { c.RecordScope.TokenLength = 257 },
		"other token format": func(c *capability, _ *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			c.RecordScope.TokenFormat = "any"
		},
		"wrong selector": func(c *capability, _ *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			c.Resource.ID.Kind = "pathSegment"
		},
		"untrusted backend credential": func(c *capability, _ *fieldConstraintsPolicy, _ *scopeBindingPolicy) {
			c.Request.Authorization = "forward-user"
		},
		"unsupported method": func(c *capability, _ *fieldConstraintsPolicy, _ *scopeBindingPolicy) { c.Method = http.MethodPut },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			c, f, b := pepMutationFixture(http.MethodPatch)
			change(&c, f, b)
			if validateMutationPolicy(c, f, b) == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
	for _, change := range []func(*fieldConstraintsPolicy, *scopeBindingPolicy){
		func(f *fieldConstraintsPolicy, _ *scopeBindingPolicy) { f.AllowedFields = []string{"id", "parent"} },
		func(f *fieldConstraintsPolicy, _ *scopeBindingPolicy) { f.RequiredFields = nil },
		func(_ *fieldConstraintsPolicy, b *scopeBindingPolicy) { b.MaxLookupBytes = 1 },
	} {
		c, f, b := pepMutationFixture(http.MethodPost)
		change(f, b)
		if validateMutationPolicy(c, f, b) == nil {
			t.Fatal("invalid create policy accepted")
		}
	}
}

func TestPEPMutationFieldBounds(t *testing.T) {
	fields := &fieldConstraintsPolicy{AllowedFields: []string{"name"}, RequiredFields: []string{"name"}}
	body := []byte(`{"name":null}`)
	if err := validateMutationFields(body, fields, uint64(len(body))); err != nil {
		t.Fatal(err)
	}
	if validateMutationFields(body, fields, uint64(len(body)-1)) == nil {
		t.Fatal("oversized body accepted")
	}
	if validateMutationFields([]byte(`{}`), fields, 100) == nil {
		t.Fatal("missing required accepted")
	}
	if validateMutationFields(nil, &fieldConstraintsPolicy{AllowedFields: []string{}}, 0) != nil {
		t.Fatal("empty delete rejected")
	}
	if validateMutationFields([]byte(`{}`), &fieldConstraintsPolicy{AllowedFields: []string{}}, 0) == nil {
		t.Fatal("delete body accepted")
	}
}

func TestPEPMutationFieldsOnlyUnsafeNeighbors(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		c, fields, _ := pepMutationFixture(http.MethodPatch)
		c.Method, c.RecordScope = method, nil
		if err := validateMutationPolicy(c, fields, nil); err != nil {
			t.Fatalf("fields-only %s JSON: %v", method, err)
		}
		c.Request.Body, c.Request.MaxBytes = "none", 0
		fields.AllowedFields = []string{}
		if err := validateMutationPolicy(c, fields, nil); err != nil {
			t.Fatalf("fields-only %s none: %v", method, err)
		}
		c.Request.Body, c.Request.MaxBytes = "opaque", 1024
		if validateMutationPolicy(c, fields, nil) == nil {
			t.Fatalf("fields-only %s opaque bypass", method)
		}
	}
}

func TestPEPMutationNarrowRootProjection(t *testing.T) {
	root, nested, items := "", "/nested", "/items"
	for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
		for _, scenario := range []string{"root", "list", "nested", "missing pointer", "envelope"} {
			c, fields, binding := pepMutationFixture(method)
			c.ResponseProjection = &responseProjectionPolicy{RecordPointer: &root, Fields: []string{"name"}}
			switch scenario {
			case "list":
				c.ResponseProjection.ListItemsPointer = &items
			case "nested":
				c.ResponseProjection.RecordPointer = &nested
			case "missing pointer":
				c.ResponseProjection.RecordPointer = nil
			case "envelope":
				c.ResponseProjection.EnvelopeFields = []string{"items"}
			}
			err := validateMutationPolicy(c, fields, binding)
			wantError := scenario != "root" || method == http.MethodDelete
			if (err != nil) != wantError {
				t.Fatalf("%s %s err=%v", method, scenario, err)
			}
		}
	}
}

func TestPEPMutationCompleteScopeCountNeighbor(t *testing.T) {
	c, fields, binding := pepMutationFixture(http.MethodPost)
	ids := make([]string, 5000)
	for i := range ids {
		ids[i] = fmt.Sprintf("%04d", i)
	}
	proof, err := prepareScopeMutation(context.Background(), c, fields, binding, []byte(`{"parent":"4999"}`), nil, pepMutationScope(ids...), pepMutationNow.Add(time.Second), nil, func() time.Time { return pepMutationNow })
	if err != nil || proof.Parent != "4999" {
		t.Fatalf("complete scope lost last parent: proof=%+v err=%v", proof, err)
	}
}

func TestPEPMutationStrictWireAndOrder(t *testing.T) {
	_, fields, binding := pepMutationFixture(http.MethodPatch)
	data, err := json.Marshal(fields)
	if err != nil || string(data) != `{"allowedFields":["conditions","name"],"domain":"objects"}` {
		t.Fatalf("fields: %s %v", data, err)
	}
	data, err = json.Marshal(binding)
	want := `{"source":"lookup","domain":"objects","identityField":"id","parentField":"parent","pathVariable":"key","lookupPathTemplate":"/metadata/{key}","lookupQuery":"fields=id%2Cparent","maxLookupBytes":1024,"invariants":{"parentImmutableInDomain":true,"serverAssignedIdentityInDomain":true,"pepOnlyUntrustedWriters":true}}`
	if err != nil || string(data) != want {
		t.Fatalf("binding: %s %v", data, err)
	}
	var decoded scopeBindingPolicy
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`null`, `[]`, `{"AllowedFields":[]}`, `{"allowedFields":null}`, `{}`, `{"allowedFields":[],"requiredFields":null}`, `{"allowedFields":[],"extra":1}`, `{"allowedFields":[],"allowedFields":[]}`} {
		var value fieldConstraintsPolicy
		if json.Unmarshal([]byte(bad), &value) == nil {
			t.Fatalf("accepted fields %s", bad)
		}
	}
	for _, bad := range []string{strings.Replace(want, `"source"`, `"Source"`, 1), strings.Replace(want, `"lookup"`, `null`, 1), strings.Replace(want, `1024`, `1.1`, 1), strings.Replace(want, `1024`, `18446744073709551616`, 1), strings.Replace(want, `"parentImmutableInDomain"`, `"ParentImmutableInDomain"`, 1), strings.Replace(want, `"parentImmutableInDomain":true`, `"parentImmutableInDomain":null`, 1), strings.Replace(want, `"source":"lookup"`, `"source":"lookup","source":"lookup"`, 1)} {
		if json.Unmarshal([]byte(bad), &decoded) == nil {
			t.Fatalf("accepted binding %s", bad)
		}
	}
}

func pepMutationCatalog() []capability {
	var caps []capability
	for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
		c, fields, binding := pepMutationFixture(method)
		c.Request.FieldConstraints, c.Request.ScopeBinding = fields, binding
		caps = append(caps, c)
	}
	return caps
}

func TestPEPMutationCatalogCoverage(t *testing.T) {
	if err := validateMutationCatalog(pepMutationCatalog()); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"duplicate capability", "unclassified alias", "unbound alias", "other credential alias", "missing fields", "domain disagreement", "profile disagreement", "width disagreement", "unconstrained unrelated service writer", "unconstrained other credential writer", "disabled unsafe alias"} {
		t.Run(scenario, func(t *testing.T) {
			caps := pepMutationCatalog()
			switch scenario {
			case "duplicate capability":
				caps[1] = caps[0]
			case "unclassified alias", "unbound alias", "other credential alias", "disabled unsafe alias":
				alias := caps[1]
				alias.CapabilityID, alias.PathTemplate, alias.RecordScope = "alias", "/custom/{key}", nil
				alias.Request.ScopeBinding = nil
				alias.Request.FieldConstraints = &fieldConstraintsPolicy{AllowedFields: []string{"name"}, Domain: "objects"}
				if scenario == "unclassified alias" {
					alias.Request.FieldConstraints.Domain = ""
				}
				if scenario == "other credential alias" {
					alias.Request.Authorization = "forward-user"
				}
				if scenario == "disabled unsafe alias" {
					alias.Enabled = false
				}
				caps = append(caps, alias)
			case "missing fields":
				caps[0].Request.FieldConstraints = nil
			case "domain disagreement":
				caps[0].Request.FieldConstraints.Domain = "other"
			case "profile disagreement":
				caps[1].Request.ScopeBinding.IdentityField = "otherId"
			case "width disagreement":
				caps[1].RecordScope.TokenLength++
			case "unconstrained unrelated service writer", "unconstrained other credential writer":
				alias := caps[1]
				alias.CapabilityID, alias.RecordScope = "unrelated", nil
				alias.Request.ScopeBinding, alias.Request.FieldConstraints = nil, nil
				if scenario == "unconstrained other credential writer" {
					alias.Request.Authorization = "forward-user"
				}
				caps = append(caps, alias)
			}
			if validateMutationCatalog(caps) == nil {
				t.Fatal("bypass accepted")
			}
		})
	}
	for _, mode := range []string{"service-token", "forward-user", "trusted-identity"} {
		caps := pepMutationCatalog()
		c, fields, _ := pepMutationFixture(http.MethodPatch)
		c.CapabilityID, c.RecordScope, c.Request.Authorization = "unrelated", nil, mode
		fields.Domain = "unrelated"
		c.Request.FieldConstraints = fields
		caps = append(caps, c)
		if err := validateMutationCatalog(caps); err != nil {
			t.Fatalf("unrelated %s: %v", mode, err)
		}
	}
	// A catalog with no binding does not opt its other unsafe capabilities in.
	c, _, _ := pepMutationFixture(http.MethodPatch)
	c.RecordScope = nil
	if err := validateMutationCatalog([]capability{c}); err != nil {
		t.Fatal(err)
	}
}

func TestPEPMutationDomainWireAndDigest(t *testing.T) {
	fields := &fieldConstraintsPolicy{AllowedFields: []string{"parent"}, RequiredFields: []string{"parent"}, Domain: "objects"}
	data, err := json.Marshal(fields)
	if err != nil || string(data) != `{"allowedFields":["parent"],"requiredFields":["parent"],"domain":"objects"}` {
		t.Fatalf("wire %s %v", data, err)
	}
	for _, bad := range []string{`{"allowedFields":[],"domain":null}`, `{"allowedFields":[],"Domain":"objects"}`, `{"allowedFields":[],"domain":"objects","domain":"other"}`} {
		var out fieldConstraintsPolicy
		if json.Unmarshal([]byte(bad), &out) == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	fields.Domain = ""
	data, _ = json.Marshal(fields)
	if string(data) != `{"allowedFields":["parent"],"requiredFields":["parent"]}` {
		t.Fatalf("domain omitted: %s", data)
	}
	for _, domain := range []string{strings.Repeat("x", 129), "objects\n"} {
		fields.Domain = domain
		if validateFieldConstraints(fields) == nil {
			t.Fatalf("invalid domain accepted %q", domain)
		}
	}
	caps := pepMutationCatalog()
	beforeCapability, beforeCatalog := capabilityDigest(caps[0]), catalogDigest(&catalog{Capabilities: caps})
	caps[0].Request.FieldConstraints.Domain = "other"
	if capabilityDigest(caps[0]) == beforeCapability || catalogDigest(&catalog{Capabilities: caps}) == beforeCatalog {
		t.Fatal("domain is not digest-bound")
	}
}
