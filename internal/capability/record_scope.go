package capability

import (
	"errors"
	"net/url"
	"sort"
	"strings"

	"github.com/ganigeorgiev/fexpr"
)

const (
	maxRecordScopeIDs       = 250
	maxClientFilterClauses  = 64
	maxRecordScopeBytesCap  = 65536
)

type recordScopeContainer struct {
	ResourceType string `json:"resourceType"`
	ResourceID   string `json:"resourceId"`
	ActionID     string `json:"actionId"`
	TenantField  string `json:"tenantField,omitempty"`
}

type recordScopeEnvelope struct {
	RecordsPointer  string `json:"recordsPointer"`
	TotalItemsField string `json:"totalItemsField,omitempty"`
	TotalPagesField string `json:"totalPagesField,omitempty"`
	PageField       string `json:"pageField,omitempty"`
	PerPageField    string `json:"perPageField,omitempty"`
}

type recordScopePolicy struct {
	FilterParameter  string                `json:"filterParameter"`
	RowKey           string                `json:"rowKey"`
	Grammar          string                `json:"grammar"`
	MaxIDs           uint64                `json:"maxIds"`
	MaxFilterBytes   uint64                `json:"maxFilterBytes"`
	AllowedFields    []string              `json:"allowedFields"`
	SortParameter    string                `json:"sortParameter,omitempty"`
	ContainerScope   *recordScopeContainer `json:"containerScope,omitempty"`
	Pagination       *paginationPolicy     `json:"pagination,omitempty"`
	ResponseEnvelope *recordScopeEnvelope  `json:"responseEnvelope,omitempty"`
}

type paginationPolicy struct {
	PageParameter      string `json:"pageParameter,omitempty"`
	PageSizeParameter  string `json:"pageSizeParameter,omitempty"`
	SkipTotalParameter string `json:"skipTotalParameter,omitempty"`
	TotalOverflowMode  string `json:"totalOverflowMode,omitempty"`
}

type recordScope struct {
	IDs              []string `json:"ids"`
	ContainerAllowed bool     `json:"containerAllowed,omitempty"`
	Overflow         bool     `json:"overflow,omitempty"`
}

// FilterGrammar abstracts upstream query filter rendering so future query
// dialects (e.g. postgrest, id_list_param) can plug into the Adaptive List
// Executor without changing authorization or planner logic.
type FilterGrammar interface {
	Name() string
	RenderIDs(rowKey string, ids []string) string
	RenderEquals(field, value string) string
	RenderFalse() string
	CombineAnd(parts ...string) string
}

type fexprGrammar struct{}

func (fexprGrammar) Name() string { return "fexpr" }

func (fexprGrammar) RenderEquals(field, value string) string {
	return field + "=" + quoteFilterText(value)
}

func (fexprGrammar) RenderFalse() string { return "1=0" }

func (fexprGrammar) RenderIDs(rowKey string, ids []string) string {
	if len(ids) == 0 {
		return "1=0"
	}
	var b strings.Builder
	b.Grow(len(ids) * (len(rowKey) + 22))
	for i, id := range ids {
		if i > 0 {
			b.WriteString("||")
		}
		b.WriteString(rowKey)
		b.WriteByte('=')
		b.WriteString(quoteFilterText(id))
	}
	return b.String()
}

func (fexprGrammar) CombineAnd(parts ...string) string {
	nonEmpty := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			nonEmpty = append(nonEmpty, p)
		}
	}
	if len(nonEmpty) == 0 {
		return ""
	}
	var b strings.Builder
	for i, p := range nonEmpty {
		if i > 0 {
			b.WriteString("&&")
		}
		b.WriteByte('(')
		b.WriteString(p)
		b.WriteByte(')')
	}
	return b.String()
}

func grammarFor(name string) (FilterGrammar, error) {
	switch name {
	case "fexpr":
		return fexprGrammar{}, nil
	default:
		return nil, errors.New("unsupported filter grammar")
	}
}

// fexpr decodes quote/backslash and n/r/t escapes, but not Go's \u or \x
// escapes. Preserve Unicode literals while escaping only its native syntax.
var filterTextEscaper = strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n", "\r", "\\r", "\t", "\\t")

func quoteFilterText(s string) string { return "\"" + filterTextEscaper.Replace(s) + "\"" }

func rootField(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func validateRecordScope(c capability) error {
	p := c.RecordScope
	if p == nil {
		return nil
	}
	if c.Request.Body != "none" || c.Method != "GET" || c.AccessMode != "authorized" || c.Resource == nil || c.Resource.ID.Kind != "constant" || p.Grammar != "fexpr" || p.MaxIDs == 0 || p.MaxIDs > maxRecordScopeIDs || p.MaxFilterBytes == 0 || p.MaxFilterBytes > maxRecordScopeBytesCap || !rootField(p.RowKey) || !rootField(p.FilterParameter) {
		return errors.New("invalid record scope policy")
	}
	last := ""
	for _, field := range p.AllowedFields {
		if !rootField(field) || field <= last {
			return errors.New("invalid scope field allowlist")
		}
		last = field
	}
	if !sort.StringsAreSorted(p.AllowedFields) || !containsField(p.AllowedFields, p.RowKey) {
		return errors.New("scope row key missing from fields")
	}
	if cs := p.ContainerScope; cs != nil {
		if cs.ResourceType == "" || cs.ResourceID == "" || cs.ActionID == "" {
			return errors.New("invalid container scope policy")
		}
		if cs.TenantField != "" && (!rootField(cs.TenantField) || !containsField(p.AllowedFields, cs.TenantField)) {
			return errors.New("invalid container scope tenant field")
		}
	}
	if env := p.ResponseEnvelope; env != nil {
		if !strings.HasPrefix(env.RecordsPointer, "/") || !rootField(strings.TrimPrefix(env.RecordsPointer, "/")) {
			return errors.New("invalid response envelope recordsPointer")
		}
		if p.Pagination == nil || p.Pagination.PageParameter == "" || p.Pagination.PageSizeParameter == "" {
			return errors.New("response envelope requires pagination page and pageSize parameters")
		}
		if c.ResponseAuthorization != nil && c.ResponseAuthorization.RecordsPointer != "" && c.ResponseAuthorization.RecordsPointer != env.RecordsPointer {
			return errors.New("response envelope recordsPointer must match responseAuthorization recordsPointer")
		}
		seenEnv := map[string]bool{strings.TrimPrefix(env.RecordsPointer, "/"): true}
		for _, f := range []string{env.TotalItemsField, env.TotalPagesField, env.PageField, env.PerPageField} {
			if f == "" {
				continue
			}
			if !rootField(f) || seenEnv[f] {
				return errors.New("invalid response envelope field")
			}
			seenEnv[f] = true
		}
	}
	foundFilter, foundSort := false, p.SortParameter == ""
	for _, q := range c.Query.Parameters {
		if q.Name == p.FilterParameter {
			foundFilter = q.Format == "text" && !q.Required && !q.Repeated
		}
		if q.Name == p.SortParameter {
			foundSort = q.Format == "text" && !q.Repeated && !q.Required
		}
	}
	if !foundFilter || !foundSort || p.SortParameter == p.FilterParameter || p.SortParameter != "" && !rootField(p.SortParameter) {
		return errors.New("invalid scope query policy")
	}
	roles := map[string]string{p.FilterParameter: "text"}
	if p.SortParameter != "" {
		roles[p.SortParameter] = "text"
	}
	if p.Pagination != nil {
		if p.Pagination.TotalOverflowMode != "" && p.Pagination.TotalOverflowMode != "sentinel" && p.Pagination.TotalOverflowMode != "strict" {
			return errors.New("invalid pagination totalOverflowMode")
		}
		for _, role := range []struct{ name, format string }{{p.Pagination.PageParameter, "uint"}, {p.Pagination.PageSizeParameter, "uint"}, {p.Pagination.SkipTotalParameter, "bool"}} {
			if role.name == "" {
				continue
			}
			if !rootField(role.name) || roles[role.name] != "" {
				return errors.New("invalid pagination role")
			}
			roles[role.name] = role.format
		}
	}
	if response := c.ResponseAuthorization; response != nil {
		if !rootField(response.QueryParameter) || roles[response.QueryParameter] != "" {
			return errors.New("invalid response expansion role")
		}
		roles[response.QueryParameter] = "text"
	}
	for _, q := range c.Query.Parameters {
		if roles[q.Name] == "" || roles[q.Name] != q.Format || q.Repeated {
			return errors.New("query parameter has no safe scope role")
		}
		delete(roles, q.Name)
	}
	if len(roles) != 0 {
		return errors.New("scope query role missing")
	}
	return nil
}

func containsField(fields []string, s string) bool {
	i := sort.SearchStrings(fields, s)
	return i < len(fields) && fields[i] == s
}

// Parse and re-render the complete expression: raw text (including comments or
// parentheses) can never escape the generated authorization conjunction.
func scopeClientFilter(raw string, p *recordScopePolicy) (string, int, error) {
	if raw == "" {
		return "", 0, nil
	}
	groups, err := fexpr.Parse(raw)
	if err != nil {
		return "", 0, err
	}
	count := 0
	var render func([]fexpr.ExprGroup) (string, error)
	token := func(t fexpr.Token) (string, error) {
		switch t.Type {
		case fexpr.TokenIdentifier:
			if t.Meta != nil || !(containsField(p.AllowedFields, t.Literal) || t.Literal == "true" || t.Literal == "false" || t.Literal == "null") {
				return "", errors.New("filter field is not allowed")
			}
			return t.Literal, nil
		case fexpr.TokenNumber:
			return t.Literal, nil
		case fexpr.TokenText:
			return quoteFilterText(t.Literal), nil
		default:
			return "", errors.New("filter functions and joins are not allowed")
		}
	}
	render = func(gs []fexpr.ExprGroup) (string, error) {
		var out strings.Builder
		for i, g := range gs {
			if i > 0 {
				if g.Join != fexpr.JoinAnd && g.Join != fexpr.JoinOr {
					return "", errors.New("invalid filter join")
				}
				out.WriteString(" " + string(g.Join) + " ")
			}
			switch e := g.Item.(type) {
			case []fexpr.ExprGroup:
				s, err := render(e)
				if err != nil {
					return "", err
				}
				out.WriteString("(" + s + ")")
			case fexpr.Expr:
				count++
				if count > maxClientFilterClauses {
					return "", errors.New("too many filter expressions")
				}
				l, err := token(e.Left)
				if err != nil {
					return "", err
				}
				r, err := token(e.Right)
				if err != nil {
					return "", err
				}
				out.WriteString(l + " " + string(e.Op) + " " + r)
			default:
				return "", errors.New("invalid filter expression")
			}
		}
		return out.String(), nil
	}
	result, err := render(groups)
	return result, count, err
}

func validateScopeRequest(raw string, p *recordScopePolicy) error {
	if p == nil {
		return nil
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return err
	}
	if _, _, err = scopeClientFilter(values.Get(p.FilterParameter), p); err != nil {
		return err
	}
	if p.SortParameter != "" && values.Get(p.SortParameter) != "" {
		for _, field := range strings.Split(values.Get(p.SortParameter), ",") {
			if strings.HasPrefix(field, "+") || strings.HasPrefix(field, "-") {
				field = field[1:]
			}
			if !containsField(p.AllowedFields, field) {
				return errors.New("sort field is not allowed")
			}
		}
	}
	return nil
}

func applyRecordScope(raw string, p *recordScopePolicy, scope *recordScope) (string, error) {
	return applyRecordScopeWithOrg(raw, p, scope, "")
}

func applyRecordScopeWithOrg(raw string, p *recordScopePolicy, scope *recordScope, verifiedOrg string) (string, error) {
	if p == nil {
		if scope != nil {
			return "", errors.New("unexpected record scope")
		}
		return raw, nil
	}
	if scope == nil {
		return "", errors.New("missing record scope")
	}
	grammar, err := grammarFor(p.Grammar)
	if err != nil {
		return "", err
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", err
	}
	client, _, err := scopeClientFilter(values.Get(p.FilterParameter), p)
	if err != nil {
		return "", err
	}

	tenantExpr := ""
	if p.ContainerScope != nil && p.ContainerScope.TenantField != "" {
		if verifiedOrg == "" {
			return "", errors.New("tenantField requires verified organization")
		}
		tenantExpr = grammar.RenderEquals(p.ContainerScope.TenantField, verifiedOrg)
	}

	// Tier 0: Container-level access (0 IDs enumerated).
	if scope.ContainerAllowed {
		if p.ContainerScope == nil {
			return "", errors.New("unexpected containerAllowed without containerScope policy")
		}
		combined := grammar.CombineAnd(tenantExpr, client)
		if combined == "" {
			return raw, nil
		}
		if uint64(len(combined)) > p.MaxFilterBytes {
			return "", errors.New("combined filter exceeds policy bound")
		}
		return replaceRawQueryParam(raw, p.FilterParameter, combined)
	}

	// Tier 2 overflow is handled by the Adaptive List Executor; if reached here
	// without ResponseEnvelope it fails closed.
	if scope.Overflow {
		return "", errors.New("record scope overflow requires streaming executor")
	}

	if scope.IDs == nil || uint64(len(scope.IDs)) > p.MaxIDs {
		return "", errors.New("missing or oversized record scope")
	}
	last := ""
	for _, id := range scope.IDs {
		if !validText(id, 256) || id == "" || id <= last {
			return "", errors.New("invalid record scope IDs")
		}
		last = id
	}
	scoped := grammar.RenderIDs(p.RowKey, scope.IDs)
	var combined string
	if len(scope.IDs) == 0 {
		combined = grammar.CombineAnd(scoped, client)
	} else {
		combined = grammar.CombineAnd(tenantExpr, scoped, client)
	}
	if uint64(len(combined)) > p.MaxFilterBytes {
		return "", errors.New("combined filter exceeds policy bound")
	}
	return replaceRawQueryParam(raw, p.FilterParameter, combined)
}

func replaceRawQueryParam(raw, paramName, paramValue string) (string, error) {
	replacement := strings.ReplaceAll(url.QueryEscape(paramName), "+", "%20") + "=" + strings.ReplaceAll(url.QueryEscape(paramValue), "+", "%20")
	// Only the declared parameter value changes. Every other raw query pair keeps
	// its byte spelling and order, including percent escape case and plus signs.
	if raw == "" {
		return replacement, nil
	}
	pieces := strings.Split(raw, "&")
	replaced := false
	for i, piece := range pieces {
		key, _, _ := strings.Cut(piece, "=")
		decoded, e := url.QueryUnescape(key)
		if e != nil {
			return "", e
		}
		if decoded == paramName {
			if replaced {
				return "", errors.New("duplicate query parameter")
			}
			pieces[i] = replacement
			replaced = true
		}
	}
	if !replaced {
		pieces = append(pieces, replacement)
	}
	return strings.Join(pieces, "&"), nil
}
