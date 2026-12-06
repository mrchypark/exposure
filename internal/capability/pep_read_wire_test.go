package capability

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPEPReadTypedWireAndDigest(t *testing.T) {
	c := nativeReadCapability()
	c.ResponseProjection.QueryParameter = "select"
	scope, err := json.Marshal(c.RecordScope)
	if err != nil {
		t.Fatal(err)
	}
	const scopeWire = `{"transport":"native-query-membership","filterParameter":"where","rowKey":"parent","grammar":"fexpr","maxIds":1080,"maxFilterBytes":3500,"allowedFields":["id","name","parent"],"sortParameter":"order","pagination":{"pageParameter":"page","pageSizeParameter":"size"},"projectionParameter":"select","scopeParameter":"scope_ids","scopeReference":"@input.query.scope_ids","tokenLength":15,"tokenFormat":"lowerAsciiAlnum","maxExpressions":200,"maxEncodedURLBytes":32768}`
	if string(scope) != scopeWire {
		t.Fatal("native scope typed order changed", string(scope))
	}
	projection, err := json.Marshal(c.ResponseProjection)
	if err != nil {
		t.Fatal(err)
	}
	const projectionWire = `{"listItemsPointer":"/rows","fields":["id","name"],"internalScopeField":"parent","envelopeFields":["count","page","rows","size"],"queryParameter":"select"}`
	if string(projection) != projectionWire {
		t.Fatal("projection typed order changed", string(projection))
	}
	c.ContractDigest = capabilityDigest(c)
	cat := organizationPolicyCatalog(c)
	if c.ContractDigest != "sha256:dad8f03d881ebd814a3f06ce610a4c67a544a32f31f21d9eb70e46ef01d408d9" || cat.CatalogDigest != "sha256:27517cc7a894bcd829fcae76514e35f8aa181df6d656c16549762b42f0fab0ce" {
		t.Fatal("shared contract/catalog digest changed", c.ContractDigest, cat.CatalogDigest)
	}
	t.Logf("new contract digest=%s catalog digest=%s scope wire digest=%s projection wire digest=%s", c.ContractDigest, cat.CatalogDigest, shaBytes(scope), shaBytes(projection))
	// This committed fixture uses the same serde-compatible typed catalog order, not pretty JSON.
	fixture, err := os.ReadFile("testdata/pep-only-read-capability.json")
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(c)
	if string(encoded) != strings.TrimSpace(string(fixture)) {
		t.Fatal("cross-language capability fixture changed", string(encoded))
	}
	base := capabilityDigest(c)
	for name, change := range map[string]func(*capability){
		"scopeParameter":     func(c *capability) { c.RecordScope.ScopeParameter = "other" },
		"scopeReference":     func(c *capability) { c.RecordScope.ScopeReference = "@other.query.scope_ids" },
		"tokenLength":        func(c *capability) { c.RecordScope.TokenLength++ },
		"tokenFormat":        func(c *capability) { c.RecordScope.TokenFormat = "other" },
		"maxExpressions":     func(c *capability) { c.RecordScope.MaxExpressions-- },
		"maxEncodedURLBytes": func(c *capability) { c.RecordScope.MaxEncodedURLBytes-- },
		"recordPointer": func(c *capability) {
			empty := ""
			c.ResponseProjection.RecordPointer = &empty
			c.ResponseProjection.ListItemsPointer = nil
		},
		"listItemsPointer":   func(c *capability) { other := "/other"; c.ResponseProjection.ListItemsPointer = &other },
		"fields":             func(c *capability) { c.ResponseProjection.Fields = []string{"name"} },
		"internalScopeField": func(c *capability) { c.ResponseProjection.InternalScopeField = "id" },
		"envelopeFields":     func(c *capability) { c.ResponseProjection.EnvelopeFields = []string{"rows"} },
		"queryParameter":     func(c *capability) { c.ResponseProjection.QueryParameter = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := nativeReadCapability()
			changed.ResponseProjection.QueryParameter = "select"
			change(&changed)
			if capabilityDigest(changed) == base {
				t.Fatal("new security field omitted from digest")
			}
		})
	}
	var roundtrip capability
	if strictJSON(fixture, &roundtrip) != nil || capabilityDigest(roundtrip) != base {
		t.Fatal("wire roundtrip mismatch")
	}
	for _, bad := range []string{strings.Replace(string(encoded), `"responseProjection":{`, `"ResponseProjection":{`, 1), strings.Replace(string(encoded), string(projection), "null", 1)} {
		var got capability
		if strictJSON([]byte(bad), &got) == nil {
			t.Fatal("invalid top-level projection admitted")
		}
	}
	old := organizationPolicyCapability("required")
	b, _ := json.Marshal(old)
	if strings.Contains(string(b), "responseProjection") {
		t.Fatal("omitted policy changed old wire")
	}
	// Existing committed catalog digests exercise old scope/organization serialization unchanged.
	loadFixtureCatalog(t)
}
