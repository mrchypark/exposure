package capability

import (
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strings"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/ganigeorgiev/fexpr"
)

type recordScopePolicy struct {
	Mutation            bool              `json:"mutation,omitempty"`
	ContextParameters   []string          `json:"contextParameters,omitempty"`
	Transport           string            `json:"transport,omitempty"`
	ScopeHeader         string            `json:"scopeHeader,omitempty"`
	FilterParameter     string            `json:"filterParameter"`
	RowKey              string            `json:"rowKey"`
	Grammar             string            `json:"grammar"`
	MaxIDs              uint64            `json:"maxIds"`
	MaxFilterBytes      uint64            `json:"maxFilterBytes"`
	AllowedFields       []string          `json:"allowedFields"`
	SortParameter       string            `json:"sortParameter,omitempty"`
	Pagination          *paginationPolicy `json:"pagination,omitempty"`
	ProjectionParameter string            `json:"projectionParameter,omitempty"`
	ScopeParameter      string            `json:"scopeParameter,omitempty"`
	ScopeReference      string            `json:"scopeReference,omitempty"`
	TokenLength         uint64            `json:"tokenLength,omitempty"`
	TokenFormat         string            `json:"tokenFormat,omitempty"`
	MaxExpressions      uint64            `json:"maxExpressions,omitempty"`
	MaxEncodedURLBytes  uint64            `json:"maxEncodedURLBytes,omitempty"`
}
type paginationPolicy struct {
	PageParameter      string `json:"pageParameter,omitempty"`
	PageSizeParameter  string `json:"pageSizeParameter,omitempty"`
	SkipTotalParameter string `json:"skipTotalParameter,omitempty"`
}
type recordScope struct {
	IDs    []string `json:"ids"`
	Digest string   `json:"digest,omitempty"`
}

func scopeIDsDigest(ids []string) string {
	b, e := json.Marshal(ids)
	if e != nil {
		return ""
	}
	b, e = jsoncanonicalizer.Transform(b)
	if e != nil {
		return ""
	}
	return shaBytes(b)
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
	headerJSON := p.Transport == "header-json" && p.ScopeHeader == "X-Authz-Scope" && p.Grammar == "json" && p.MaxIDs <= 5000
	legacy := p.Transport == "" && p.ScopeHeader == "" && p.Grammar == "fexpr" && p.MaxIDs <= 199
	native := p.Transport == nativeMembershipTransport
	if err := validateNativeMembership(c); err != nil {
		return err
	}
	if p.Transport == pepMutationTransport {
		return validateMutationPolicy(c, c.Request.FieldConstraints, c.Request.ScopeBinding)
	}
	if c.AccessMode != "authorized" || c.Resource == nil || c.Resource.ID.Kind != "constant" || (!headerJSON && !legacy && !native) || p.MaxIDs == 0 || !rootField(p.RowKey) {
		return errors.New("invalid record scope policy")
	}
	last := ""
	for _, field := range p.AllowedFields {
		if !(rootField(field) || native && projectionPath(field)) || field <= last {
			return errors.New("invalid scope field allowlist")
		}
		last = field
	}
	if !sort.StringsAreSorted(p.AllowedFields) || !containsField(p.AllowedFields, p.RowKey) {
		return errors.New("scope row key missing from fields")
	}
	if p.Mutation {
		jsonWrite := (c.Method == "POST" || c.Method == "PATCH") && c.Request.Body == "json" && c.Request.MaxBytes > 0
		emptyDelete := c.Method == "DELETE" && c.Request.Body == "none" && c.Request.MaxBytes == 0
		if !headerJSON || (!jsonWrite && !emptyDelete) || c.Query.Mode != "none" || len(c.Query.Parameters) != 0 || len(p.ContextParameters) != 0 || p.FilterParameter != "" || p.MaxFilterBytes != 0 || p.SortParameter != "" || p.Pagination != nil || p.ProjectionParameter != "" || c.ResponseAuthorization != nil || len(p.AllowedFields) != 1 {
			return errors.New("invalid explicit mutation scope policy")
		}
		return nil
	}
	if c.Request.Body != "none" || c.Method != "GET" || p.MaxFilterBytes == 0 || p.MaxFilterBytes > 65536 || !rootField(p.FilterParameter) {
		return errors.New("invalid read scope policy")
	}
	sortParameter := dataSortParameter(c)
	foundFilter, foundSort := false, sortParameter == ""
	for _, q := range c.Query.Parameters {
		if q.Name == p.FilterParameter {
			foundFilter = q.Format == "text" && !q.Required && !q.Repeated
		}
		if q.Name == sortParameter {
			foundSort = q.Format == "text" && !q.Repeated && !q.Required
		}
	}
	if !foundFilter || !foundSort || sortParameter == p.FilterParameter || sortParameter != "" && !rootField(sortParameter) {
		return errors.New("invalid scope query policy")
	}
	roles := map[string]string{p.FilterParameter: "text"}
	if sortParameter != "" {
		roles[sortParameter] = "text"
	}
	if p.Pagination != nil {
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
	projection := projectionParameter(c)
	if projection != "" {
		if !rootField(projection) || roles[projection] != "" {
			return errors.New("ambiguous projection parameter")
		}
		roles[projection] = "text"
	}
	last = ""
	for _, name := range p.ContextParameters {
		if !headerJSON || !rootField(name) || name <= last || roles[name] != "" {
			return errors.New("invalid scope context parameter")
		}
		last = name
		for _, q := range c.Query.Parameters {
			if q.Name == name && !q.Repeated {
				roles[name] = q.Format
			}
		}
		if roles[name] == "" {
			return errors.New("undeclared scope context parameter")
		}
	}
	if c.DataConditions != nil {
		mapped := map[string]bool{}
		for _, rule := range c.DataConditions.Rules {
			if rule.Source != "query" {
				continue
			}
			if roles[rule.Parameter] != "" && !mapped[rule.Parameter] {
				return errors.New("criterion parameter collides with scope query role")
			}
			roles[rule.Parameter] = "text"
			mapped[rule.Parameter] = true
		}
	}
	for _, q := range c.Query.Parameters {
		if q.OmitFromUpstream {
			continue
		}
		if q.Name == projection && q.Required {
			return errors.New("projection parameter must be optional")
		}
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
	if uint64(len(raw)) > p.MaxFilterBytes {
		return "", 0, errors.New("client filter exceeds policy bound")
	}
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
				if count > 200 {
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
	if p.Mutation {
		if raw != "" {
			return errors.New("mutation scope does not accept query parameters")
		}
		return nil
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return err
	}
	if uint64(len(values.Get(p.FilterParameter))) > p.MaxFilterBytes {
		return errors.New("client filter exceeds policy bound")
	}
	if p.Transport != nativeMembershipTransport && p.ProjectionParameter != "" && values.Get(p.ProjectionParameter) != "" {
		seen := map[string]bool{}
		for _, field := range strings.Split(values.Get(p.ProjectionParameter), ",") {
			root, _, nested := strings.Cut(field, ".")
			validLeaf := p.Transport == "header-json" && nested && containsField(p.AllowedFields, root)
			if validLeaf {
				for _, part := range strings.Split(field, ".") {
					validLeaf = validLeaf && rootField(part)
				}
			}
			if (!containsField(p.AllowedFields, field) && !validLeaf) || seen[field] {
				return errors.New("invalid field selection")
			}
			seen[field] = true
		}
	}
	// The authenticated backend adapter owns native filter/sort field resolution.
	if p.Transport == "header-json" {
		return nil
	}
	_, count, err := scopeClientFilter(values.Get(p.FilterParameter), p)
	if err != nil {
		return err
	}
	if p.Transport == nativeMembershipTransport {
		if err := rejectScopeCarrier(values, p); err != nil {
			return err
		}
		if uint64(count)+2 > p.MaxExpressions {
			return errors.New("client filter exceeds native expression budget")
		}
	}
	if p.SortParameter != "" && values.Get(p.SortParameter) != "" {
		return validateSortQuery(values.Get(p.SortParameter), p.AllowedFields)
	}
	return nil
}

func validateSortQuery(raw string, fields []string) error {
	if raw == "" {
		return nil
	}
	for _, field := range strings.Split(raw, ",") {
		if strings.HasPrefix(field, "+") || strings.HasPrefix(field, "-") {
			field = field[1:]
		}
		if !containsField(fields, field) {
			return errors.New("sort field is not allowed")
		}
	}
	return nil
}
func applyRecordScope(raw string, p *recordScopePolicy, scope *recordScope) (string, error) {
	if p == nil {
		if scope != nil {
			return "", errors.New("unexpected record scope")
		}
		return raw, nil
	}
	if scope == nil || scope.IDs == nil || uint64(len(scope.IDs)) > p.MaxIDs {
		return "", errors.New("missing or oversized record scope")
	}
	if p.Transport == nativeMembershipTransport {
		return applyNativeMembership(raw, p, scope)
	}
	if p.Mutation && raw != "" {
		return "", errors.New("mutation scope does not accept query parameters")
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", err
	}
	var client string
	var count int
	if p.Transport != "header-json" {
		client, count, err = scopeClientFilter(values.Get(p.FilterParameter), p)
		if err != nil {
			return "", err
		}
	} else if uint64(len(values.Get(p.FilterParameter))) > p.MaxFilterBytes {
		return "", errors.New("client filter exceeds policy bound")
	}
	parts := make([]string, 0, len(scope.IDs))
	last := ""
	for _, id := range scope.IDs {
		if !validText(id, 256) || id == "" || id <= last {
			return "", errors.New("invalid record scope IDs")
		}
		last = id
		parts = append(parts, p.RowKey+" = "+quoteFilterText(id))
	}
	if p.Transport == "header-json" {
		b, _ := json.Marshal(scope)
		if len(b) > 48<<10 || scope.Digest != scopeIDsDigest(scope.IDs) {
			return "", errors.New("invalid or oversized scope digest")
		}
		return raw, nil
	}
	scoped := "1 = 0"
	clauses := len(parts)
	if clauses == 0 {
		clauses = 1
	} else {
		scoped = strings.Join(parts, " || ")
	}
	if count+clauses > 200 {
		return "", errors.New("too many combined filter expressions")
	}
	combined := "(" + scoped + ")"
	if client != "" {
		combined = combined + " && (" + client + ")"
	}
	if uint64(len(combined)) > p.MaxFilterBytes {
		return "", errors.New("combined filter exceeds policy bound")
	}
	return replaceQueryParameter(raw, p.FilterParameter, combined)
}

func replaceQueryParameter(raw, name, value string) (string, error) {
	replacement := strings.ReplaceAll(url.QueryEscape(name), "+", "%20") + "=" + strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
	// Only the declared filter value changes. Every other raw query pair keeps
	// its byte spelling and order, including percent escape case and plus signs.
	pieces := strings.Split(raw, "&")
	replaced := false
	for i, piece := range pieces {
		key, _, _ := strings.Cut(piece, "=")
		decoded, e := url.QueryUnescape(key)
		if e != nil {
			return "", e
		}
		if decoded == name {
			if replaced {
				return "", errors.New("duplicate filter")
			}
			pieces[i] = replacement
			replaced = true
		}
	}
	if !replaced {
		if raw == "" {
			return replacement, nil
		}
		pieces = append(pieces, replacement)
	}
	return strings.Join(pieces, "&"), nil
}
