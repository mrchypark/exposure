package contracts

import (
	"strings"
	"testing"
)

func BenchmarkIsDigest(b *testing.B) {
	valid := "sha256:" + strings.Repeat("a", 64)
	invalid := "sha256:" + strings.Repeat("A", 64)

	b.Run("valid", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if !IsDigest(valid) {
				b.Fatal("expected valid digest")
			}
		}
	})
	b.Run("invalid", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if IsDigest(invalid) {
				b.Fatal("expected invalid digest")
			}
		}
	})
}

func BenchmarkIsPrincipalDigest(b *testing.B) {
	valid := strings.Repeat("b", 64)
	invalid := strings.Repeat("z", 64)

	b.Run("valid", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if !IsPrincipalDigest(valid) {
				b.Fatal("expected valid principal digest")
			}
		}
	})
	b.Run("invalid", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if IsPrincipalDigest(invalid) {
				b.Fatal("expected invalid principal digest")
			}
		}
	})
}

func BenchmarkDigest(b *testing.B) {
	payload := map[string]any{
		"schemaVersion": 1,
		"providerId":    "example-provider",
		"generation":    42,
		"capabilities": []map[string]any{
			{"capabilityId": "item.read", "method": "GET", "pathTemplate": "/items/{id}"},
			{"capabilityId": "item.write", "method": "POST", "pathTemplate": "/items/{id}"},
		},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Digest(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStrictDecode(b *testing.B) {
	raw := []byte(`{"providerId":"example-provider","generation":42,"active":true}`)
	type sample struct {
		ProviderID string `json:"providerId"`
		Generation uint64 `json:"generation"`
		Active     bool   `json:"active"`
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var dst sample
		if err := StrictDecode(raw, &dst); err != nil {
			b.Fatal(err)
		}
	}
}
