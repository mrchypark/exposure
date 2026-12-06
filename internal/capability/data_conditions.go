package capability

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type dataConditionsPolicy struct {
	FilterParameter string                       `json:"filterParameter,omitempty"`
	AllowedFields   []string                     `json:"allowedFields,omitempty"`
	MaxFilterBytes  uint64                       `json:"maxFilterBytes"`
	MaxExpressions  uint64                       `json:"maxExpressions"`
	Rules           []dataConditionRule          `json:"rules"`
	DenialResponse  *dataConditionDenialResponse `json:"denialResponse,omitempty"`
	SortParameter   string                       `json:"sortParameter,omitempty"`
}

type dataConditionRule struct {
	Field        string          `json:"field"`
	Operator     string          `json:"operator"`
	Source       string          `json:"source"`
	Value        json.RawMessage `json:"value,omitempty"`
	Parameter    string          `json:"parameter,omitempty"`
	DefaultValue json.RawMessage `json:"defaultValue,omitempty"`
	Format       string          `json:"format,omitempty"`
}

type dataConditionDenialResponse struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

func (p *dataConditionsPolicy) UnmarshalJSON(b []byte) error {
	type wire dataConditionsPolicy
	var out wire
	if err := strictPolicyObject(b, &out); err != nil {
		return err
	}
	*p = dataConditionsPolicy(out)
	return nil
}

func (r *dataConditionRule) UnmarshalJSON(b []byte) error {
	type wire dataConditionRule
	var out wire
	if err := strictPolicyObject(b, &out); err != nil {
		return err
	}
	*r = dataConditionRule(out)
	return nil
}

func (d *dataConditionDenialResponse) UnmarshalJSON(b []byte) error {
	type wire dataConditionDenialResponse
	var out wire
	if err := strictPolicyObject(b, &out); err != nil {
		return err
	}
	*d = dataConditionDenialResponse(out)
	return nil
}

var errDataConditionDenied = errors.New("data condition denied")

func dataConditionText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c < ' ' && c != '\n' && c != '\r' && c != '\t' {
			return false
		}
	}
	return true
}

func dataConditionScalar(raw json.RawMessage) (any, error) {
	var value any
	if !utf8.Valid(raw) || json.Unmarshal(raw, &value) != nil {
		return nil, errors.New("invalid data condition scalar")
	}
	switch v := value.(type) {
	case bool:
		return v, nil
	case string:
		if !dataConditionText(v) {
			return nil, errors.New("unsupported data condition text")
		}
		return v, nil
	default:
		return nil, errors.New("data conditions require strings or booleans")
	}
}

func dataConditionOperator(operator string) string {
	switch operator {
	case "eq":
		return "="
	case "ne":
		return "!="
	case "lt":
		return "<"
	case "lte":
		return "<="
	case "gt":
		return ">"
	case "gte":
		return ">="
	default:
		return ""
	}
}

func validateDataConditionPolicy(p *dataConditionsPolicy) error {
	if p == nil {
		return nil
	}
	if p.MaxFilterBytes == 0 || p.MaxFilterBytes > 65536 || p.MaxExpressions == 0 || p.MaxExpressions > 200 || len(p.Rules) == 0 || uint64(len(p.Rules)) > p.MaxExpressions || p.FilterParameter != "" && !rootField(p.FilterParameter) {
		return errors.New("invalid data condition bounds")
	}
	previous := ""
	for _, field := range p.AllowedFields {
		if !projectionPath(field) || field <= previous {
			return errors.New("invalid data condition field allowlist")
		}
		previous = field
	}
	for _, r := range p.Rules {
		if !rootField(r.Field) || r.Field == "true" || r.Field == "false" || r.Field == "null" || dataConditionOperator(r.Operator) == "" {
			return errors.New("invalid data condition field or operator")
		}
		switch r.Source {
		case "literal":
			value, err := dataConditionScalar(r.Value)
			if err != nil || r.Parameter != "" || len(r.DefaultValue) != 0 || r.Format != "" {
				return errors.New("invalid literal data condition")
			}
			if _, boolean := value.(bool); boolean && r.Operator != "eq" && r.Operator != "ne" {
				return errors.New("boolean data conditions require equality")
			}
		case "query":
			if !rootField(r.Parameter) || r.Parameter == p.FilterParameter || len(r.Value) != 0 || r.Format != "" {
				return errors.New("invalid query data condition")
			}
			if len(r.DefaultValue) != 0 {
				value, err := dataConditionScalar(r.DefaultValue)
				if _, ok := value.(string); err != nil || !ok {
					return errors.New("query data condition default must be a string")
				}
			}
		case "requestTime":
			if r.Format != "rfc3339Nano" && r.Format != "utcMillis" || len(r.Value) != 0 || r.Parameter != "" || len(r.DefaultValue) != 0 {
				return errors.New("invalid request-time data condition")
			}
		default:
			return errors.New("invalid data condition source")
		}
	}
	if d := p.DenialResponse; d != nil {
		var body map[string]json.RawMessage
		if d.Status != 403 && d.Status != 404 || len(d.Body) > 4096 || !utf8.Valid(d.Body) || rejectDuplicateJSONKeys(d.Body) != nil || json.Unmarshal(d.Body, &body) != nil || body == nil {
			return errors.New("invalid data condition denial response")
		}
	}
	return nil
}

func validateDataConditions(c capability, p *dataConditionsPolicy) error {
	if err := validateDataConditionPolicy(p); err != nil || p == nil {
		return err
	}
	if c.Method != "GET" || c.AccessMode != "authorized" || c.Request.Body != "none" || c.Request.Authorization != "service-token" || c.Batch != nil || c.ResponseAuthorization != nil || c.ResponseProjection == nil || c.Resource == nil {
		return errors.New("data conditions require projected authorized reads")
	}
	projection := c.ResponseProjection
	if (projection.RecordPointer == nil) == (projection.ListItemsPointer == nil) || projection.RecordPointer != nil && *projection.RecordPointer != "" || projection.ListItemsPointer != nil && (!strings.HasPrefix(*projection.ListItemsPointer, "/") || !rootField(strings.TrimPrefix(*projection.ListItemsPointer, "/"))) {
		return errors.New("invalid data condition response shape")
	}
	if projection.ListItemsPointer != nil && p.FilterParameter == "" || c.RecordScope == nil && len(p.AllowedFields) == 0 {
		return errors.New("data conditions require native filter and client field roles")
	}
	reserved := map[string]bool{}
	if sort := dataSortParameter(c); sort != "" {
		reserved[sort] = true
	}
	if name := projectionParameter(c); name != "" {
		reserved[name] = true
	}
	if scope := c.RecordScope; scope != nil {
		if p.FilterParameter != scope.FilterParameter || scope.Transport != nativeMembershipTransport || len(scope.ContextParameters) != 0 {
			return errors.New("data conditions require matching native filter transport")
		}
		if len(p.AllowedFields) != 0 && !slices.Equal(p.AllowedFields, scope.AllowedFields) {
			return errors.New("data condition and scope field allowlists differ")
		}
		for _, name := range []string{scope.ScopeParameter, scope.SortParameter} {
			if name != "" {
				reserved[name] = true
			}
		}
		if page := scope.Pagination; page != nil {
			for _, name := range []string{page.PageParameter, page.PageSizeParameter, page.SkipTotalParameter} {
				if name != "" {
					reserved[name] = true
				}
			}
		}
	}
	if reserved[p.FilterParameter] {
		return errors.New("ambiguous data condition filter role")
	}
	parameters := map[string]queryParam{}
	for _, q := range c.Query.Parameters {
		if _, duplicate := parameters[q.Name]; duplicate {
			return errors.New("duplicate data condition query declaration")
		}
		parameters[q.Name] = q
	}
	if p.FilterParameter != "" {
		q, found := parameters[p.FilterParameter]
		if !found || q.Format != "text" || q.Repeated || q.Required || q.MaxBytes == 0 {
			return errors.New("invalid data condition filter query role")
		}
	}
	for _, r := range p.Rules {
		if r.Source != "query" {
			continue
		}
		q, found := parameters[r.Parameter]
		if !found || q.Format != "text" || q.Required || q.Repeated || q.MaxBytes == 0 || reserved[r.Parameter] {
			return errors.New("invalid data condition source query role")
		}
	}
	return nil
}

type resolvedDataCondition struct {
	field    string
	operator string
	value    any
}

type resolvedDataConditions struct {
	Clauses      []string
	LeafCost     int
	NeededFields []string
	rules        []resolvedDataCondition
}

// The caller supplies one captured clock and reuses this result for native filtering and checking.
func resolveDataConditions(p *dataConditionsPolicy, rawQuery string, now time.Time) (*resolvedDataConditions, error) {
	if err := validateDataConditionPolicy(p); err != nil || p == nil {
		return nil, err
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, err
	}
	for _, values := range query {
		if len(values) != 1 {
			return nil, errors.New("duplicate data condition query parameter")
		}
	}
	resolved := &resolvedDataConditions{LeafCost: len(p.Rules)}
	for _, r := range p.Rules {
		var value any
		switch r.Source {
		case "literal":
			value, err = dataConditionScalar(r.Value)
		case "query":
			if values, found := query[r.Parameter]; found {
				value = values[0]
			} else if len(r.DefaultValue) != 0 {
				value, err = dataConditionScalar(r.DefaultValue)
			} else {
				return nil, errors.New("missing data condition query parameter")
			}
		case "requestTime":
			layout := time.RFC3339Nano
			if r.Format == "utcMillis" {
				layout = "2006-01-02 15:04:05.000Z"
			}
			value = now.UTC().Format(layout)
		}
		if err != nil {
			return nil, err
		}
		var literal string
		switch v := value.(type) {
		case string:
			if !dataConditionText(v) {
				return nil, errors.New("unsupported data condition text")
			}
			literal = quoteFilterText(v)
		case bool:
			literal = "false"
			if v {
				literal = "true"
			}
		}
		resolved.Clauses = append(resolved.Clauses, "("+r.Field+" "+dataConditionOperator(r.Operator)+" "+literal+")")
		resolved.NeededFields = append(resolved.NeededFields, r.Field)
		resolved.rules = append(resolved.rules, resolvedDataCondition{r.Field, r.Operator, value})
	}
	if uint64(len(strings.Join(resolved.Clauses, " && "))) > p.MaxFilterBytes {
		return nil, errors.New("data condition predicate exceeds byte budget")
	}
	slices.Sort(resolved.NeededFields)
	resolved.NeededFields = slices.Compact(resolved.NeededFields)
	return resolved, nil
}

func checkDataConditionRecord(data json.RawMessage, resolved *resolvedDataConditions) error {
	var record map[string]json.RawMessage
	if json.Unmarshal(data, &record) != nil || record == nil {
		return errors.New("invalid data condition record")
	}
	for _, r := range resolved.rules {
		value, err := dataConditionScalar(record[r.field])
		if err != nil {
			return errDataConditionDenied
		}
		comparison := 0
		switch expected := r.value.(type) {
		case string:
			actual, ok := value.(string)
			if !ok {
				return errDataConditionDenied
			}
			comparison = strings.Compare(actual, expected)
		case bool:
			actual, ok := value.(bool)
			if !ok {
				return errDataConditionDenied
			}
			if actual != expected {
				comparison = 1
			}
		default:
			return errors.New("invalid resolved data condition")
		}
		matches := r.operator == "eq" && comparison == 0 || r.operator == "ne" && comparison != 0 || r.operator == "lt" && comparison < 0 || r.operator == "lte" && comparison <= 0 || r.operator == "gt" && comparison > 0 || r.operator == "gte" && comparison >= 0
		if !matches {
			return errDataConditionDenied
		}
	}
	return nil
}

// A list violation rejects the entire native response; rows/count/page/order are never repaired here.
func checkDataConditions(data []byte, projection *responseProjectionPolicy, resolved *resolvedDataConditions) error {
	if resolved == nil {
		return nil
	}
	if projection == nil || len(resolved.rules) == 0 || !utf8.Valid(data) || rejectDuplicateJSONKeys(data) != nil {
		return errors.New("invalid data condition response")
	}
	if projection.RecordPointer != nil && *projection.RecordPointer == "" && projection.ListItemsPointer == nil {
		return checkDataConditionRecord(data, resolved)
	}
	if projection.ListItemsPointer == nil || projection.RecordPointer != nil || !strings.HasPrefix(*projection.ListItemsPointer, "/") || !rootField(strings.TrimPrefix(*projection.ListItemsPointer, "/")) {
		return errors.New("invalid data condition projection")
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(data, &envelope) != nil || envelope == nil {
		return errors.New("invalid data condition envelope")
	}
	items := envelope[strings.TrimPrefix(*projection.ListItemsPointer, "/")]
	var records []json.RawMessage
	if !bytes.HasPrefix(bytes.TrimSpace(items), []byte("[")) || json.Unmarshal(items, &records) != nil {
		return errors.New("invalid data condition items")
	}
	for _, record := range records {
		if err := checkDataConditionRecord(record, resolved); err != nil {
			return err
		}
	}
	return nil
}
