package capability

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

func (p *queryParam) UnmarshalJSON(b []byte) error {
	type wire queryParam
	var out wire
	if err := strictJSON(b, &out); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	for name, value := range fields {
		if strings.EqualFold(name, "omitFromUpstream") && (name != "omitFromUpstream" || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
			return errors.New("invalid query omission spelling or null")
		}
	}
	*p = queryParam(out)
	return nil
}
func validateQueryHints(c capability) error {
	reserved := []string{projectionParameter(c), dataSortParameter(c)}
	if c.Resource != nil && c.Resource.ID.Kind == "queryScalar" {
		reserved = append(reserved, c.Resource.ID.Name)
	}
	if p := c.RecordScope; p != nil {
		reserved = append(reserved, p.FilterParameter, p.SortParameter, p.ProjectionParameter, p.ScopeParameter)
		if p.Pagination != nil {
			reserved = append(reserved, p.Pagination.PageParameter, p.Pagination.PageSizeParameter, p.Pagination.SkipTotalParameter)
		}
	}
	if p := c.DataConditions; p != nil {
		reserved = append(reserved, p.FilterParameter, p.SortParameter)
		for _, rule := range p.Rules {
			if rule.Source == "query" {
				reserved = append(reserved, rule.Parameter)
			}
		}
	}
	for _, q := range c.Query.Parameters {
		if !q.OmitFromUpstream {
			continue
		}
		if c.Method != "GET" || c.AccessMode != "authorized" || q.Required || q.Repeated || !rootField(q.Name) || q.Format == "" || q.Format == "text" && (q.MaxBytes == 0 || q.MaxBytes > 4096) {
			return errors.New("invalid optional routing hint")
		}
		for _, name := range reserved {
			if name != "" && strings.EqualFold(name, q.Name) {
				return errors.New("routing hint collides with signed query role")
			}
		}
		count := 0
		for _, other := range c.Query.Parameters {
			if strings.EqualFold(other.Name, q.Name) {
				count++
			}
		}
		if count != 1 {
			return errors.New("routing hint query alias declaration")
		}
	}
	return nil
}
func validateHintRequest(raw string, policy queryPolicy) error {
	for _, pair := range strings.Split(raw, "&") {
		key, _, _ := strings.Cut(pair, "=")
		decoded, err := url.QueryUnescape(key)
		if err != nil {
			return err
		}
		for _, p := range policy.Parameters {
			if p.OmitFromUpstream && strings.EqualFold(decoded, p.Name) && key != p.Name {
				return errors.New("routing hint key alias")
			}
		}
	}
	return nil
}
func omitUpstreamQuery(raw string, policy queryPolicy) (string, error) {
	if err := validateHintRequest(raw, policy); err != nil {
		return "", err
	}
	kept := make([]string, 0)
	for _, pair := range strings.Split(raw, "&") {
		key, _, _ := strings.Cut(pair, "=")
		decoded, err := url.QueryUnescape(key)
		if err != nil {
			return "", err
		}
		omit := false
		for _, p := range policy.Parameters {
			omit = omit || p.OmitFromUpstream && decoded == p.Name
		}
		if !omit {
			kept = append(kept, pair)
		}
	}
	return strings.Join(kept, "&"), nil
}
