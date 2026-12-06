package capability

import (
	"bytes"
	"os"
	"testing"
)

func TestGrantIndependentEscapingHTTPFixture(t *testing.T) {
	for _, name := range []string{"grant-escaping-http-html.json", "grant-escaping-http-nohtml.json"} {
		t.Run(name, func(t *testing.T) {
			frame, err := os.ReadFile("testdata/" + name)
			if err != nil {
				t.Fatal(err)
			}
			var cat catalog
			if err := strictJSON(frame, &cat); err != nil {
				t.Fatal(err)
			}
			const contract = "sha256:007d1e2394c628968848d85b0388d733e671f187b9fca196f5537388328b97a1"
			const typed = "sha256:9a9243cd9a675331d91375969eeda7627dcef622d61a071a5084655dc9b91951"
			if len(cat.Capabilities) != 1 {
				t.Fatal("invalid independent fixture")
			}
			cap := cat.Capabilities[0]
			if err := validateCapability(cap); err != nil {
				t.Fatal("Grant-valid independent fixture rejected", err)
			}
			if got := capabilityDigest(cap); got != contract {
				t.Fatal("independent contract mismatch", got)
			}
			if got := catalogDigest(&cat); got != typed {
				t.Fatal("independent typed catalog mismatch", got)
			}
			// Independent peer bytes pin the typed product, not the JSON engine.
			expected, err := os.ReadFile("testdata/grant-escaping-catalog.canonical.json")
			if err != nil {
				t.Fatal(err)
			}
			wire := struct {
				SchemaVersion uint64       `json:"schemaVersion"`
				ProviderID    string       `json:"providerId"`
				Generation    uint64       `json:"generation"`
				Capabilities  []capability `json:"capabilities"`
			}{cat.SchemaVersion, cat.ProviderID, cat.Generation, cat.Capabilities}
			actual, err := typedCatalogJSON(wire)
			if err != nil || !bytes.Equal(actual, bytes.TrimSuffix(expected, []byte("\n"))) {
				t.Fatalf("independent typed bytes differ: %s (%v)", actual, err)
			}
		})
	}
}

func TestGrantIndependentAmendmentFixtures(t *testing.T) {
	for _, fixture := range []struct{ name, contract, typed string }{
		{"grant-wire-amendments-capability.json", "sha256:28ac761fdbf8de09e56f179e4461ddc773155176bf2d00c7f919578da37dedf7", "sha256:3e5f524240d96ac21656f67d57b4138ee99d58ce7bd2df1563b97e1d59c115b3"},
		{"grant-mutation-lookup-denial-capability.json", "sha256:2ec8c8bd6e6986db93b368cdd53d819fc15205b65bf7222d9084e8e292850fc8", "sha256:9218db04f6f1e2a2147c45800bb4fe44613252cc322925288b59a1385ed12ad8"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			wire, err := os.ReadFile("testdata/" + fixture.name)
			if err != nil {
				t.Fatal(err)
			}
			var c capability
			if err := strictJSON(wire, &c); err != nil {
				t.Fatal(err)
			}
			if err := validateCapability(c); err != nil {
				t.Fatal(err)
			}
			if got := capabilityDigest(c); got != fixture.contract {
				t.Fatal("peer contract mismatch", got)
			}
			cat := catalog{SchemaVersion: 1, ProviderID: "records", Generation: 1, Capabilities: []capability{c}}
			if got := catalogDigest(&cat); got != fixture.typed {
				t.Fatal("peer typed mismatch", got)
			}
		})
	}
}
