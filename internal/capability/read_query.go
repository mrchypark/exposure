package capability

import (
	"errors"
	"net/url"
	"strings"
)

type readConditionsKey struct{}

func dataSortParameter(c capability) string {
	if c.DataConditions != nil && c.DataConditions.SortParameter != "" {
		return c.DataConditions.SortParameter
	}
	if c.RecordScope != nil {
		return c.RecordScope.SortParameter
	}
	return ""
}

func mappedConditionParameter(p *dataConditionsPolicy, name string) bool {
	if p != nil {
		for _, rule := range p.Rules {
			if rule.Source == "query" && rule.Parameter == name {
				return true
			}
		}
	}
	return false
}
func validateReadDataRoles(c capability) error {
	p := c.DataConditions
	if p == nil {
		return nil
	}
	roles := map[string]bool{}
	sort := dataSortParameter(c)
	if c.RecordScope != nil && p.SortParameter != "" && c.RecordScope.SortParameter != "" && p.SortParameter != c.RecordScope.SortParameter {
		return errors.New("data/scope sort query roles differ")
	}
	for _, name := range []string{p.FilterParameter, projectionParameter(c), sort} {
		if name != "" {
			roles[name] = true
		}
	}
	for _, rule := range p.Rules {
		if rule.Source == "query" {
			if roles[rule.Parameter] {
				return errors.New("criterion parameter collides with query role")
			}
		}
	}
	if c.RecordScope != nil && uint64(2+len(p.Rules)) > min(c.RecordScope.MaxExpressions, p.MaxExpressions) {
		return errors.New("scope and criteria exceed expression budget")
	}
	for _, q := range c.Query.Parameters {
		if q.OmitFromUpstream {
			continue
		}
		if roles[q.Name] || mappedConditionParameter(p, q.Name) {
			continue
		}
		if c.RecordScope != nil {
			continue
		} // The scope validator owns its complete signed role map.
		if (q.Format != "uint" && q.Format != "bool") || q.Repeated {
			return errors.New("unmapped data query parameter")
		}
	}
	if sort != "" {
		found := false
		for _, q := range c.Query.Parameters {
			if q.Name == sort {
				found = rootField(sort) && q.Format == "text" && !q.Required && !q.Repeated && q.MaxBytes > 0
			}
		}
		if !found || sort == p.FilterParameter || sort == projectionParameter(c) {
			return errors.New("invalid signed sort query role")
		}
	}
	return nil
}
func dataClientPolicy(c capability) *recordScopePolicy {
	if c.RecordScope != nil {
		return c.RecordScope
	}
	return &recordScopePolicy{FilterParameter: c.DataConditions.FilterParameter, AllowedFields: c.DataConditions.AllowedFields, MaxFilterBytes: c.DataConditions.MaxFilterBytes}
}
func validateReadDataRequest(raw string, c capability, resolved *resolvedDataConditions) error {
	if resolved == nil {
		return nil
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return err
	}
	p := dataClientPolicy(c)
	if err := validateSortQuery(values.Get(dataSortParameter(c)), p.AllowedFields); err != nil {
		return err
	}
	client, count, err := scopeClientFilter(values.Get(p.FilterParameter), p)
	if err != nil {
		return err
	}
	limit, bytes := c.DataConditions.MaxExpressions, c.DataConditions.MaxFilterBytes
	reserve := 0
	if c.RecordScope != nil {
		limit = min(limit, p.MaxExpressions)
		bytes = min(bytes, p.MaxFilterBytes)
		reserve = 2
	}
	if uint64(count+reserve+resolved.LeafCost) > limit {
		return errors.New("combined client/scope/criteria expression budget")
	}
	parts := append([]string{}, resolved.Clauses...)
	if client != "" {
		parts = append(parts, "("+client+")")
	}
	if uint64(len(strings.Join(parts, " && "))) > bytes {
		return errors.New("combined criteria filter byte budget")
	}
	return nil
}
func applyReadQuery(raw string, c capability, scope *recordScope, resolved *resolvedDataConditions) (string, error) {
	if c.RecordScope != nil && c.RecordScope.Transport == pepMutationTransport {
		if err := validateMutationScope(c.RecordScope, scope); err != nil {
			return "", err
		}
		return raw, nil
	}
	if resolved == nil {
		return applyRecordScope(raw, c.RecordScope, scope)
	}
	if c.RecordScope != nil {
		return applyNativeMembershipConditions(raw, c.RecordScope, scope, c.DataConditions, resolved)
	}
	if _, err := applyRecordScope(raw, nil, scope); err != nil {
		return "", err
	}
	if c.DataConditions.FilterParameter == "" {
		return raw, nil
	}
	if err := validateReadDataRequest(raw, c, resolved); err != nil {
		return "", err
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", err
	}
	client, _, err := scopeClientFilter(values.Get(c.DataConditions.FilterParameter), dataClientPolicy(c))
	if err != nil {
		return "", err
	}
	parts := append([]string{}, resolved.Clauses...)
	if client != "" {
		parts = append(parts, "("+client+")")
	}
	return replaceQueryParameter(raw, c.DataConditions.FilterParameter, strings.Join(parts, " && "))
}
