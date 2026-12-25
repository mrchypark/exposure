package main

import (
	"encoding/json"
	"testing"

	"github.com/mrchypark/exposure/pkg/pdpbackend"
	"github.com/mrchypark/grant/pkg/pdp"
)

func TestInProcessBackendInterfaces(t *testing.T) {
	var _ pdpbackend.Backend = (*inProcessBackend)(nil)
	var _ pdpbackend.DirectBatchChecker = (*inProcessBackend)(nil)
}

func TestGrantV0231AuthorizationResourceWireJSON(t *testing.T) {
	var wire struct {
		Checks []pdp.ApplicationCheck `json:"checks"`
	}
	raw := []byte(`{"checks":[{"action":"p.item.read","resource":{"provider":"p","type":"item","id":"item-1"}}]}`)
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("expected wire JSON to unmarshal: %v", err)
	}
	if len(wire.Checks) != 1 || wire.Checks[0].Resource.ProviderID != "p" || wire.Checks[0].Resource.ResourceType != "item" || wire.Checks[0].Resource.ID != "item-1" {
		t.Fatalf("unexpected decoded check: %+v", wire.Checks)
	}

	// Conflicting aliases and unknown fields must fail closed.
	for _, bad := range []string{
		`{"checks":[{"action":"p.item.read","resource":{"provider":"p","providerId":"q","type":"item","id":"item-1"}}]}`,
		`{"checks":[{"action":"p.item.read","resource":{"provider":"p","type":"item","id":"item-1","extra":"bad"}}]}`,
	} {
		var dst struct {
			Checks []pdp.ApplicationCheck `json:"checks"`
		}
		if err := json.Unmarshal([]byte(bad), &dst); err == nil {
			t.Fatalf("expected error for invalid payload: %s", bad)
		}
	}
}
