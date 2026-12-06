package capability

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
)

const nativeMembershipTransport = "native-query-membership"

type projectionReceipt struct {
	resourceID      string
	verifiedSubject string
	originalAuth    string
	scope           *recordScope
	mutation        *mutationProof
}
type projectionReceiptKey struct{}

// New policy objects reject encoding/json's case aliases and null-to-zero coercions.
func strictPolicyObject(b []byte, dst any) error {
	if err := rejectDuplicateJSONKeys(b); err != nil {
		return err
	}
	if err := strictJSON(b, dst); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || fields == nil {
		return errors.New("invalid policy object")
	}
	names := map[string]bool{}
	typ := reflect.TypeOf(dst).Elem()
	for i := 0; i < typ.NumField(); i++ {
		names[strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]] = true
	}
	for name, value := range fields {
		if !names[name] || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errors.New("invalid policy field spelling or null")
		}
	}
	return nil
}

func (p *recordScopePolicy) UnmarshalJSON(b []byte) error {
	type wire recordScopePolicy
	var out wire
	if err := strictJSON(b, &out); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	for name := range fields {
		for _, added := range []string{"scopeParameter", "scopeReference", "tokenLength", "tokenFormat", "maxExpressions", "maxEncodedURLBytes"} {
			mutationToken := out.Transport == pepMutationTransport && (added == "tokenLength" || added == "tokenFormat")
			if strings.EqualFold(name, added) && out.Transport != nativeMembershipTransport && !mutationToken {
				return errors.New("native membership fields require native transport")
			}
		}
	}
	if out.Transport == nativeMembershipTransport || out.Transport == pepMutationTransport {
		if err := strictPolicyObject(b, &out); err != nil {
			return err
		}
	}
	*p = recordScopePolicy(out)
	return nil
}

func validateNativeMembership(c capability) error {
	p := c.RecordScope
	if p == nil {
		return nil
	}
	native := p.Transport == nativeMembershipTransport
	if p.Transport == pepMutationTransport {
		return validateMutationPolicy(c, c.Request.FieldConstraints, c.Request.ScopeBinding)
	}
	configured := p.ScopeParameter != "" || p.ScopeReference != "" || p.TokenLength != 0 || p.TokenFormat != "" || p.MaxExpressions != 0 || p.MaxEncodedURLBytes != 0
	if !native {
		if configured {
			return errors.New("native membership fields require native transport")
		}
		return nil
	}
	if c.Method != "GET" || c.Request.Body != "none" || c.Request.Authorization != "service-token" || c.ResponseProjection == nil || p.Mutation || p.ScopeHeader != "" || p.Grammar != "fexpr" || p.MaxIDs > 5000 || len(p.ContextParameters) != 0 || c.Batch != nil || c.ResponseAuthorization != nil || p.TokenLength == 0 || p.TokenLength > 256 || p.TokenFormat != "lowerAsciiAlnum" || p.MaxExpressions < 2 || p.MaxExpressions > 200 || p.MaxEncodedURLBytes == 0 || !rootField(p.ScopeParameter) || p.ScopeParameter == p.FilterParameter || projectionParameter(c) == "" {
		return errors.New("invalid native membership policy")
	}
	if p.ScopeReference == "" || len(p.ScopeReference) > 256 || strings.Trim(p.ScopeReference, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@.") != "" {
		return errors.New("invalid native scope reference")
	}
	parts := strings.Split(strings.TrimPrefix(p.ScopeReference, "@"), ".")
	if len(parts) < 2 || parts[len(parts)-1] != p.ScopeParameter {
		return errors.New("native scope reference must name its carrier")
	}
	for _, part := range parts {
		if !rootField(part) {
			return errors.New("invalid native scope reference segment")
		}
	}
	for _, q := range c.Query.Parameters {
		if strings.EqualFold(q.Name, p.ScopeParameter) {
			return errors.New("scope carrier cannot be a client query parameter")
		}
	}
	return nil
}

func fixedScopeToken(s string, width uint64) bool {
	return uint64(len(s)) == width && width > 0 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789") == ""
}
func rejectScopeCarrier(values url.Values, p *recordScopePolicy) error {
	for name := range values {
		if strings.EqualFold(name, p.ScopeParameter) {
			return errors.New("caller supplied scope carrier")
		}
	}
	return nil
}
func applyNativeMembership(raw string, p *recordScopePolicy, scope *recordScope) (string, error) {
	return applyNativeMembershipConditions(raw, p, scope, nil, nil)
}

func applyNativeMembershipConditions(raw string, p *recordScopePolicy, scope *recordScope, policy *dataConditionsPolicy, conditions *resolvedDataConditions) (string, error) {
	if err := validateScopeRequest(raw, p); err != nil {
		return "", err
	}
	if scope == nil || scope.IDs == nil || uint64(len(scope.IDs)) > p.MaxIDs {
		return "", errors.New("missing or oversized native scope")
	}
	b, err := json.Marshal(scope)
	if err != nil || len(b) > 48<<10 || scope.Digest != scopeIDsDigest(scope.IDs) {
		return "", errors.New("invalid native scope digest or size")
	}
	previous := ""
	for _, id := range scope.IDs {
		if !fixedScopeToken(id, p.TokenLength) || id <= previous {
			return "", errors.New("invalid native scope token")
		}
		previous = id
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", err
	}
	client, count, err := scopeClientFilter(values.Get(p.FilterParameter), p)
	if err != nil {
		return "", err
	}
	predicate := "1 = 0"
	carrier := ""
	if len(scope.IDs) > 0 {
		predicate = p.RowKey + ` != "" && ` + p.ScopeReference + " ~ " + p.RowKey
		carrier = "|" + strings.Join(scope.IDs, "|") + "|"
	}
	filter := "(" + predicate + ")"
	if client != "" {
		filter += " && (" + client + ")"
	}
	bytes, expressions := p.MaxFilterBytes, p.MaxExpressions
	if conditions != nil {
		filter += " && " + strings.Join(conditions.Clauses, " && ")
		count += conditions.LeafCost
		bytes, expressions = min(bytes, policy.MaxFilterBytes), min(expressions, policy.MaxExpressions)
	}
	if uint64(count)+2 > expressions || uint64(len(filter)) > bytes {
		return "", errors.New("native filter exceeds byte budget")
	}
	query, err := replaceQueryParameter(raw, p.FilterParameter, filter)
	if err != nil {
		return "", err
	}
	return replaceQueryParameter(query, p.ScopeParameter, carrier)
}
