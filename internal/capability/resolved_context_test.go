package capability

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResolvedOrganizationRequiresActualHeaderAbsence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		allow  bool
		valid  bool
	}{
		{"absent opt-in", nil, true, true},
		{"absent default", nil, false, false},
		{"explicit fenced", []string{"tenant-a"}, true, true},
		{"empty", []string{""}, true, false},
		{"whitespace", []string{" "}, true, false},
		{"trimmed", []string{" tenant-a"}, true, false},
		{"duplicate", []string{"tenant-a", "tenant-b"}, true, false},
		{"control", []string{"tenant\x00a"}, true, false},
		{"invalid UTF8", []string{string([]byte{255})}, true, false},
		{"oversize", []string{strings.Repeat("a", 513)}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/records", nil)
			for _, value := range tc.values {
				r.Header.Add("X-Organization-ID", value)
			}
			org, err := requestOrganization(r, tc.allow)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v error=%v", tc.valid, err)
			}
			if tc.valid && len(tc.values) == 1 && org != tc.values[0] {
				t.Fatal("explicit context was changed")
			}
		})
	}
}

func TestResolvedOrganizationPolicyIsOptIn(t *testing.T) {
	c := organizationPolicyCapability("resolved")
	if err := validateCapability(c); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"Resolved", "resolve", "automatic"} {
		c.OrganizationContext = mode
		if validateCapability(c) == nil {
			t.Fatalf("unknown mode %q admitted", mode)
		}
	}
}
