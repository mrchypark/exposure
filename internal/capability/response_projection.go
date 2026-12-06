package capability

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

type responseProjectionPolicy struct {
	RecordPointer      *string                 `json:"recordPointer,omitempty"`
	ListItemsPointer   *string                 `json:"listItemsPointer,omitempty"`
	Fields             []string                `json:"fields"`
	InternalScopeField string                  `json:"internalScopeField,omitempty"`
	EnvelopeFields     []string                `json:"envelopeFields,omitempty"`
	QueryParameter     string                  `json:"queryParameter,omitempty"`
	FieldVisibility    []fieldVisibilityPolicy `json:"fieldVisibility,omitempty"`
}

type fieldVisibilityPolicy struct {
	Field        string `json:"field"`
	PublicField  string `json:"publicField"`
	SubjectField string `json:"subjectField"`
}

func (p *fieldVisibilityPolicy) UnmarshalJSON(b []byte) error {
	type wire fieldVisibilityPolicy
	var out wire
	if err := strictPolicyObject(b, &out); err != nil {
		return err
	}
	*p = fieldVisibilityPolicy(out)
	return nil
}

func (p *responseProjectionPolicy) UnmarshalJSON(b []byte) error {
	type wire responseProjectionPolicy
	var out wire
	if err := strictPolicyObject(b, &out); err != nil {
		return err
	}
	*p = responseProjectionPolicy(out)
	return nil
}
func projectionParameter(c capability) string {
	if c.ResponseProjection != nil && c.ResponseProjection.QueryParameter != "" {
		return c.ResponseProjection.QueryParameter
	}
	if c.RecordScope != nil {
		return c.RecordScope.ProjectionParameter
	}
	return ""
}
func projectionPath(field string) bool {
	if len(field) > 512 {
		return false
	}
	for _, part := range strings.Split(field, ".") {
		if !rootField(part) {
			return false
		}
	}
	return true
}
func validateResponseProjection(c capability) error {
	p := c.ResponseProjection
	if p == nil {
		return nil
	}
	writeRoot := (c.Method == "POST" || c.Method == "PATCH") && c.Request.Body == "json" && c.Request.FieldConstraints != nil && p.RecordPointer != nil && *p.RecordPointer == "" && p.ListItemsPointer == nil && len(p.EnvelopeFields) == 0
	if (!writeRoot && (c.Method != "GET" || c.Request.Body != "none")) || c.AccessMode != "authorized" || c.Request.Authorization != "service-token" || c.Resource == nil || c.Batch != nil || c.ResponseAuthorization != nil || (p.RecordPointer == nil) == (p.ListItemsPointer == nil) || len(p.Fields) == 0 {
		return errors.New("invalid response projection policy")
	}
	if p.FieldVisibility != nil {
		if c.Method != "GET" || c.Request.Body != "none" || len(p.FieldVisibility) == 0 || len(p.FieldVisibility) > 64 {
			return errors.New("invalid field visibility policy")
		}
		previous := ""
		for _, rule := range p.FieldVisibility {
			if !projectionPath(rule.Field) || !projectionPath(rule.PublicField) || !projectionPath(rule.SubjectField) || strings.Count(rule.Field, ".") >= 16 || strings.Count(rule.PublicField, ".") >= 16 || strings.Count(rule.SubjectField, ".") >= 16 || rule.Field <= previous || !slices.Contains(p.Fields, rule.Field) {
				return errors.New("invalid field visibility paths")
			}
			previous = rule.Field
		}
	}
	if p.RecordPointer != nil {
		if *p.RecordPointer != "" || len(p.EnvelopeFields) != 0 {
			return errors.New("invalid record projection pointer")
		}
	}
	if p.ListItemsPointer != nil {
		if !strings.HasPrefix(*p.ListItemsPointer, "/") || !rootField(strings.TrimPrefix(*p.ListItemsPointer, "/")) || len(p.EnvelopeFields) == 0 {
			return errors.New("invalid list projection pointer")
		}
		previous := ""
		for _, name := range p.EnvelopeFields {
			if !rootField(name) || name <= previous {
				return errors.New("invalid projection envelope fields")
			}
			previous = name
		}
		if !slices.Contains(p.EnvelopeFields, strings.TrimPrefix(*p.ListItemsPointer, "/")) {
			return errors.New("projection envelope omits list items")
		}
	}
	previous := ""
	for _, field := range p.Fields {
		if !projectionPath(field) || field <= previous || previous != "" && strings.HasPrefix(field, previous+".") {
			return errors.New("invalid projection fields")
		}
		previous = field
	}
	if p.InternalScopeField != "" {
		if !rootField(p.InternalScopeField) || c.RecordScope == nil && c.Resource.ID.Kind != "pathSegment" || c.RecordScope != nil && p.InternalScopeField != c.RecordScope.RowKey {
			return errors.New("invalid projection scope field")
		}
	}
	if c.RecordScope != nil && c.RecordScope.Transport == nativeMembershipTransport && p.InternalScopeField != c.RecordScope.RowKey {
		return errors.New("native projection requires scope field")
	}
	if c.RecordScope != nil && p.QueryParameter != "" && c.RecordScope.ProjectionParameter != "" && p.QueryParameter != c.RecordScope.ProjectionParameter {
		return errors.New("projection query parameters differ")
	}
	parameter := projectionParameter(c)
	if parameter != "" && !rootField(parameter) {
		return errors.New("invalid projection query parameter")
	}
	found := parameter == ""
	names := map[string]bool{}
	for _, q := range c.Query.Parameters {
		if names[q.Name] {
			return errors.New("duplicate projection query declaration")
		}
		names[q.Name] = true
		if q.Name == parameter {
			found = q.Format == "text" && !q.Required && !q.Repeated && q.MaxBytes > 0
		}
	}
	if !found {
		return errors.New("projection query parameter missing or unsafe")
	}
	return nil
}

func requestedProjection(raw string, c capability) ([]string, error) {
	p := c.ResponseProjection
	if p == nil {
		return nil, nil
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return nil, err
	}
	parameter := projectionParameter(c)
	selected := slices.Clone(p.Fields)
	if parameter != "" {
		if input, ok := values[parameter]; ok {
			if len(input) != 1 || input[0] == "" {
				return nil, errors.New("invalid field selection")
			}
			selected = strings.Split(input[0], ",")
			for i := range selected {
				selected[i] = strings.TrimSpace(selected[i])
			}
		}
	}
	seen := map[string]bool{}
	for _, field := range selected {
		allowed := slices.Contains(p.Fields, field)
		if projectionPath(field) {
			for _, root := range p.Fields {
				allowed = allowed || strings.HasPrefix(field, root+".")
			}
		}
		if !allowed || seen[field] {
			return nil, errors.New("field selection outside projection")
		}
		seen[field] = true
	}
	return selected, nil
}
func projectionQuery(raw string, c capability, conditions *resolvedDataConditions) (string, error) {
	selected, err := requestedProjection(raw, c)
	if err != nil {
		return "", err
	}
	parameter := projectionParameter(c)
	if parameter == "" {
		return raw, nil
	}
	internal := c.ResponseProjection.InternalScopeField
	if internal != "" && !slices.Contains(selected, internal) {
		selected = append(selected, internal)
	}
	if conditions != nil {
		for _, field := range conditions.NeededFields {
			if !slices.Contains(selected, field) {
				selected = append(selected, field)
			}
		}
	}
	for _, rule := range c.ResponseProjection.FieldVisibility {
		for _, field := range []string{rule.PublicField, rule.SubjectField} {
			if !slices.Contains(selected, field) {
				selected = append(selected, field)
			}
		}
	}
	slices.Sort(selected)
	return replaceQueryParameter(raw, parameter, strings.Join(selected, ","))
}

func projectResponse(data []byte, c capability, raw string, proof *projectionReceipt) ([]byte, error) {
	p := c.ResponseProjection
	fail := errors.New("invalid projected response")
	if p == nil {
		return data, nil
	}
	if len(p.FieldVisibility) > 0 && (proof == nil || proof.verifiedSubject == "") {
		return nil, fail
	}
	if !utf8.Valid(data) || rejectDuplicateJSONKeys(data) != nil {
		return nil, fail
	}
	selected, err := requestedProjection(raw, c)
	if err != nil {
		return nil, err
	}
	projectRecord := func(data json.RawMessage) (json.RawMessage, error) {
		var record map[string]json.RawMessage
		if strictJSON(data, &record) != nil || record == nil {
			return nil, fail
		}
		if p.InternalScopeField != "" {
			var id string
			if proof == nil || json.Unmarshal(record[p.InternalScopeField], &id) != nil {
				return nil, fail
			}
			if c.RecordScope != nil {
				if proof.scope == nil {
					return nil, fail
				}
				if c.RecordScope.Transport == nativeMembershipTransport && !fixedScopeToken(id, c.RecordScope.TokenLength) {
					return nil, fail
				}
				if _, ok := slices.BinarySearch(proof.scope.IDs, id); !ok {
					return nil, fail
				}
			} else if id != proof.resourceID {
				return nil, fail
			}
		}
		if binding := c.Request.ScopeBinding; binding != nil {
			var identity, parent string
			if proof == nil || proof.mutation == nil || json.Unmarshal(record[binding.IdentityField], &identity) != nil || json.Unmarshal(record[binding.ParentField], &parent) != nil || parent != proof.mutation.Parent || !fixedScopeToken(identity, c.RecordScope.TokenLength) || proof.mutation.Identity != "" && identity != proof.mutation.Identity {
				return nil, fail
			}
		}
		fields := selected
		for _, rule := range p.FieldVisibility {
			var public bool
			var subject string
			_ = json.Unmarshal(projectionValue(record, rule.PublicField), &public)
			_ = json.Unmarshal(projectionValue(record, rule.SubjectField), &subject)
			if public || subject != "" && subject == proof.verifiedSubject {
				continue
			}
			visible := make([]string, 0, len(fields))
			for _, field := range fields {
				if field != rule.Field && !strings.HasPrefix(field, rule.Field+".") {
					visible = append(visible, field)
				}
			}
			fields = visible
		}
		return projectJSONFields(record, fields)
	}
	if p.RecordPointer != nil {
		return projectRecord(data)
	}
	var envelope map[string]json.RawMessage
	if strictJSON(data, &envelope) != nil || envelope == nil || len(envelope) != len(p.EnvelopeFields) {
		return nil, fail
	}
	for name := range envelope {
		if !slices.Contains(p.EnvelopeFields, name) {
			return nil, fail
		}
	}
	key := strings.TrimPrefix(*p.ListItemsPointer, "/")
	var records []json.RawMessage
	if !bytes.HasPrefix(bytes.TrimSpace(envelope[key]), []byte("[")) || strictJSON(envelope[key], &records) != nil {
		return nil, fail
	}
	for i, record := range records {
		records[i], err = projectRecord(record)
		if err != nil {
			return nil, err
		}
	}
	envelope[key], err = json.Marshal(records)
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope)
}

func projectionValue(record map[string]json.RawMessage, path string) json.RawMessage {
	for {
		root, rest, deep := strings.Cut(path, ".")
		value := record[root]
		if !deep {
			return value
		}
		record = nil
		if strictJSON(value, &record) != nil || record == nil {
			return nil
		}
		path = rest
	}
}

// Copy exact native values, traversing only declared object paths, never query semantics.
func projectJSONFields(source map[string]json.RawMessage, fields []string) ([]byte, error) {
	result := map[string]json.RawMessage{}
	nested := map[string][]string{}
	for _, field := range fields {
		root, rest, deep := strings.Cut(field, ".")
		if deep {
			nested[root] = append(nested[root], rest)
		} else if value, ok := source[root]; ok {
			result[root] = value
		}
	}
	for root, paths := range nested {
		if _, entireRoot := result[root]; entireRoot {
			continue
		}
		value, ok := source[root]
		if !ok {
			continue
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			result[root] = value
			continue
		}
		var object map[string]json.RawMessage
		if strictJSON(value, &object) != nil || object == nil {
			return nil, errors.New("non-object projection path")
		}
		projected, err := projectJSONFields(object, paths)
		if err != nil {
			return nil, err
		}
		result[root] = projected
	}
	return json.Marshal(result)
}
