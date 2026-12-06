package capability

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func visibilityCapability() capability {
	c := organizationPolicyCapability("optional")
	c.Method = "GET"
	c.Request.Authorization = "service-token"
	c.Request.ForwardHeaders = nil
	root := ""
	c.ResponseProjection = &responseProjectionPolicy{RecordPointer: &root, Fields: []string{"contact", "id"}, FieldVisibility: []fieldVisibilityPolicy{{Field: "contact", PublicField: "flags.public", SubjectField: "identity.subject"}}}
	return c
}

func TestFieldVisibilityRawValuesAndNamespace(t *testing.T) {
	c := visibilityCapability()
	proof := &projectionReceipt{verifiedSubject: "ordinary/user-one"}
	for _, tc := range []struct {
		name, data string
		visible    bool
	}{
		{"public", `{"contact":"private","flags":{"public":true}}`, true},
		{"false other", `{"contact":"private","flags":{"public":false},"identity":{"subject":"ordinary/other"}}`, false},
		{"self", `{"contact":"private","flags":{"public":false},"identity":{"subject":"ordinary/user-one"}}`, true},
		{"missing public self", `{"contact":"private","identity":{"subject":"ordinary/user-one"}}`, true},
		{"missing", `{"contact":"private"}`, false},
		{"null", `{"contact":"private","flags":{"public":null},"identity":{"subject":null}}`, false},
		{"string true", `{"contact":"private","flags":{"public":"true"},"identity":{"subject":"ordinary/other"}}`, false},
		{"number true", `{"contact":"private","flags":{"public":1},"identity":{"subject":1}}`, false},
		{"array", `{"contact":"private","flags":{"public":[true]},"identity":{"subject":["ordinary/user-one"]}}`, false},
		{"object", `{"contact":"private","flags":{"public":{}},"identity":{"subject":{}}}`, false},
		{"wrong parent", `{"contact":"private","flags":true,"identity":"ordinary/user-one"}`, false},
		{"bare ID", `{"contact":"private","identity":{"subject":"user-one"}}`, false},
		{"other namespace", `{"contact":"private","identity":{"subject":"viewer/user-one"}}`, false},
		{"service actor", `{"contact":"private","identity":{"subject":"service-account"}}`, false},
		{"outer keys must not merge", `{"contact":"private","flags":{},"public":true,"identity":{},"subject":"ordinary/user-one"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := projectResponse([]byte(tc.data), c, "", proof)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]json.RawMessage
			_ = json.Unmarshal(out, &got)
			if _, ok := got["contact"]; ok != tc.visible {
				t.Fatalf("visibility=%v want %v", ok, tc.visible)
			}
			if strings.Contains(string(out), "flags") || strings.Contains(string(out), "identity") {
				t.Fatal("helper leaked")
			}
		})
	}
	for _, proof := range []*projectionReceipt{nil, {}, {resourceID: "ordinary/user-one"}} {
		if _, err := projectResponse([]byte(`{"contact":"private","flags":{"public":true}}`), c, "", proof); err == nil {
			t.Fatal("visibility without verified principal admitted")
		}
	}
	// Descendant selection cannot bypass a gate on an allowed object.
	c.ResponseProjection.QueryParameter = "pick"
	out, err := projectResponse([]byte(`{"contact":{"address":"private"}}`), c, "pick=contact.address", proof)
	if err != nil || string(out) != `{}` {
		t.Fatal("descendant bypass", string(out), err)
	}
	c.ResponseProjection.Fields = []string{"flags.public", "id", "identity.subject"}
	c.ResponseProjection.FieldVisibility = []fieldVisibilityPolicy{{Field: "id", PublicField: "flags.public", SubjectField: "identity.subject"}}
	out, err = projectResponse([]byte(`{"id":"one","flags":{"public":true},"identity":{"subject":"ordinary/other"}}`), c, "", proof)
	if err != nil || !strings.Contains(string(out), "identity") {
		t.Fatal("explicitly allowed helper lost", err)
	}
	// Apply independently per row while preserving the envelope and exact large numbers.
	c = visibilityCapability()
	rows := "/items"
	c.ResponseProjection.RecordPointer = nil
	c.ResponseProjection.ListItemsPointer = &rows
	c.ResponseProjection.EnvelopeFields = []string{"items", "total"}
	out, err = projectResponse([]byte(`{"items":[{"contact":"self","identity":{"subject":"ordinary/user-one"}},{"contact":"other"}],"total":9007199254740993}`), c, "", proof)
	if err != nil || string(out) != `{"items":[{"contact":"self"},{}],"total":9007199254740993}` {
		t.Fatal(string(out), err)
	}
}

func TestFieldVisibilityValidationAndTypedDigest(t *testing.T) {
	c := visibilityCapability()
	if err := validateResponseProjection(c); err != nil {
		t.Fatal(err)
	}
	bounded := visibilityCapability()
	bounded.ResponseProjection.FieldVisibility[0].PublicField = strings.Repeat("a.", 15) + "a"
	if err := validateResponseProjection(bounded); err != nil {
		t.Fatal("sixteen segments rejected", err)
	}
	base := capabilityDigest(c)
	for _, change := range []func(*fieldVisibilityPolicy){func(p *fieldVisibilityPolicy) { p.Field = "id" }, func(p *fieldVisibilityPolicy) { p.PublicField = "other" }, func(p *fieldVisibilityPolicy) { p.SubjectField = "other" }} {
		changed := c
		policy := *c.ResponseProjection
		policy.FieldVisibility = slices.Clone(policy.FieldVisibility)
		change(&policy.FieldVisibility[0])
		changed.ResponseProjection = &policy
		if capabilityDigest(changed) == base {
			t.Fatal("visibility metadata omitted from digest")
		}
	}
	b, _ := json.Marshal(c.ResponseProjection)
	if !strings.HasSuffix(string(b), `"fieldVisibility":[{"field":"contact","publicField":"flags.public","subjectField":"identity.subject"}]}`) {
		t.Fatal("typed wire order changed")
	}
	for _, bad := range []string{
		`null`, `[]`, `[null]`, `[{}]`,
		`[{"Field":"contact","publicField":"flags.public","subjectField":"identity.subject"}]`,
		`[{"field":"contact","field":"id","publicField":"flags.public","subjectField":"identity.subject"}]`,
		`[{"field":"contact","publicField":null,"subjectField":"identity.subject"}]`,
		`[{"field":"contact","publicField":"flags.public","subjectField":"identity.subject","unknown":"x"}]`,
	} {
		var got responseProjectionPolicy
		raw := `{"recordPointer":"","fields":["contact","id"],"fieldVisibility":` + bad + `}`
		err := strictJSON([]byte(raw), &got)
		changed := c
		changed.ResponseProjection = &got
		if err == nil && validateResponseProjection(changed) == nil {
			t.Fatal("ambiguous visibility admitted", bad)
		}
	}
	for name, change := range map[string]func(*capability){
		"write":              func(c *capability) { c.Method = "POST"; c.Request.Body = "json" },
		"unallowed":          func(c *capability) { c.ResponseProjection.FieldVisibility[0].Field = "secret" },
		"invalid path":       func(c *capability) { c.ResponseProjection.FieldVisibility[0].PublicField = "flags.*" },
		"catalog whitespace": func(c *capability) { c.ResponseProjection.FieldVisibility[0].PublicField = " flags.public" },
		"long path": func(c *capability) {
			c.ResponseProjection.FieldVisibility[0].SubjectField = strings.Repeat("a.", 256) + "a"
		},
		"seventeen segments": func(c *capability) {
			c.ResponseProjection.FieldVisibility[0].PublicField = strings.Repeat("a.", 16) + "a"
		},
		"duplicate": func(c *capability) {
			c.ResponseProjection.FieldVisibility = append(c.ResponseProjection.FieldVisibility, c.ResponseProjection.FieldVisibility[0])
		},
		"unsorted": func(c *capability) {
			c.ResponseProjection.FieldVisibility = append([]fieldVisibilityPolicy{{Field: "id", PublicField: "p", SubjectField: "s"}}, c.ResponseProjection.FieldVisibility...)
		},
		"too many":         func(c *capability) { c.ResponseProjection.FieldVisibility = make([]fieldVisibilityPolicy, 65) },
		"parent overlap":   func(c *capability) { c.ResponseProjection.Fields = []string{"contact", "contact.address", "id"} },
		"forward user":     func(c *capability) { c.Request.Authorization = "forward-user" },
		"trusted identity": func(c *capability) { c.Request.Authorization = "trusted-identity" },
	} {
		t.Run(name, func(t *testing.T) {
			c := visibilityCapability()
			change(&c)
			if validateResponseProjection(c) == nil {
				t.Fatal("unsafe policy admitted")
			}
		})
	}
	c = visibilityCapability()
	c.ResponseProjection.QueryParameter = "pick"
	c.Query = queryPolicy{Mode: "exact", Parameters: []queryParam{{Name: "pick", Format: "text", MaxBytes: 512}}}
	raw, err := projectionQuery("pick=id", c, nil)
	values, _ := url.ParseQuery(raw)
	if err != nil || values.Get("pick") != "flags.public,id,identity.subject" {
		t.Fatal("raw helper projection missing", raw, err)
	}
	for _, raw := range []string{"pick=identity.subject", "pick=flags.public"} {
		if _, err := requestedProjection(raw, c); err == nil {
			t.Fatal("caller selected internal helper")
		}
	}
}
