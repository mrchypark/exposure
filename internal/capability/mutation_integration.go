package capability

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

func writeDeclaredDenial(w http.ResponseWriter, denial *dataConditionDenialResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(denial.Status)
	_, _ = w.Write(denial.Body)
}

func (p *requestPolicy) UnmarshalJSON(b []byte) error {
	type wire requestPolicy
	var out wire
	if err := strictJSON(b, &out); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	for name, value := range fields {
		for _, added := range []string{"fieldConstraints", "scopeBinding"} {
			if strings.EqualFold(name, added) && (name != added || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
				return errors.New("invalid mutation policy spelling or null")
			}
		}
	}
	*p = requestPolicy(out)
	return nil
}
func validateMutationScope(p *recordScopePolicy, scope *recordScope) error {
	if scope == nil || scope.IDs == nil || uint64(len(scope.IDs)) > p.MaxIDs {
		return errors.New("missing mutation scope")
	}
	data, err := json.Marshal(scope)
	if err != nil || len(data) > 48<<10 || scope.Digest != scopeIDsDigest(scope.IDs) {
		return errors.New("invalid mutation scope digest/bytes")
	}
	previous := ""
	for _, id := range scope.IDs {
		if !fixedScopeToken(id, p.TokenLength) || id <= previous {
			return errors.New("invalid mutation scope tokens")
		}
		previous = id
	}
	return nil
}
