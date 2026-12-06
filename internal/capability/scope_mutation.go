package capability

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

const pepMutationTransport = "pep-mutation"

// Field names and domain invariants are reviewed catalog data, never provider rules.
type fieldConstraintsPolicy struct {
	AllowedFields  []string `json:"allowedFields"`
	RequiredFields []string `json:"requiredFields,omitempty"`
	Domain         string   `json:"domain,omitempty"`
}

type scopeBindingPolicy struct {
	Source             string                       `json:"source"`
	Domain             string                       `json:"domain"`
	IdentityField      string                       `json:"identityField"`
	ParentField        string                       `json:"parentField"`
	PathVariable       string                       `json:"pathVariable,omitempty"`
	LookupPathTemplate string                       `json:"lookupPathTemplate,omitempty"`
	LookupQuery        string                       `json:"lookupQuery,omitempty"`
	MaxLookupBytes     uint64                       `json:"maxLookupBytes,omitempty"`
	Invariants         scopeBindingInvariants       `json:"invariants"`
	DenialResponse     *dataConditionDenialResponse `json:"denialResponse,omitempty"`
}

type scopeBindingInvariants struct {
	ParentImmutableInDomain        bool `json:"parentImmutableInDomain"`
	ServerAssignedIdentityInDomain bool `json:"serverAssignedIdentityInDomain"`
	PEPOnlyUntrustedWriters        bool `json:"pepOnlyUntrustedWriters"`
}

func (p *fieldConstraintsPolicy) UnmarshalJSON(b []byte) error {
	type wire fieldConstraintsPolicy
	var out wire
	if err := strictPolicyObject(b, &out); err != nil {
		return err
	}
	if out.AllowedFields == nil {
		return errors.New("field constraints require allowedFields")
	}
	*p = fieldConstraintsPolicy(out)
	return nil
}

func (p *scopeBindingPolicy) UnmarshalJSON(b []byte) error {
	type wire scopeBindingPolicy
	var out wire
	if err := strictPolicyObject(b, &out); err != nil {
		return err
	}
	*p = scopeBindingPolicy(out)
	return nil
}

func (p *scopeBindingInvariants) UnmarshalJSON(b []byte) error {
	type wire scopeBindingInvariants
	var out wire
	if err := strictPolicyObject(b, &out); err != nil {
		return err
	}
	*p = scopeBindingInvariants(out)
	return nil
}

func validateFieldConstraints(p *fieldConstraintsPolicy) error {
	if p == nil || p.AllowedFields == nil || len(p.AllowedFields) > 128 || len(p.RequiredFields) > 128 {
		return errors.New("missing or oversized field constraints")
	}
	if p.Domain != "" && !validText(p.Domain, 128) {
		return errors.New("invalid mutation domain")
	}
	for _, fields := range [][]string{p.AllowedFields, p.RequiredFields} {
		previous := ""
		for _, field := range fields {
			if !rootField(field) || field <= previous {
				return errors.New("field constraints must be sorted unique root fields")
			}
			previous = field
		}
	}
	for _, field := range p.RequiredFields {
		if !containsField(p.AllowedFields, field) {
			return errors.New("required field is not allowed")
		}
	}
	return nil
}

func mutationObject(body []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(body) || rejectDuplicateJSONKeys(body) != nil {
		return nil, errors.New("invalid mutation JSON")
	}
	var object map[string]json.RawMessage
	if strictJSON(body, &object) != nil || object == nil {
		return nil, errors.New("mutation requires an object")
	}
	return object, nil
}

// Validate without reserializing: the caller forwards the original receipt-bound bytes.
func validateMutationFields(body []byte, fields *fieldConstraintsPolicy, maxBytes uint64) error {
	if err := validateFieldConstraints(fields); err != nil {
		return err
	}
	if uint64(len(body)) > maxBytes {
		return errors.New("mutation body exceeds bound")
	}
	if maxBytes == 0 {
		if len(body) != 0 || len(fields.AllowedFields) != 0 || len(fields.RequiredFields) != 0 {
			return errors.New("invalid body-none constraints")
		}
		return nil
	}
	object, err := mutationObject(body)
	if err != nil {
		return err
	}
	for field := range object {
		if !rootField(field) || !containsField(fields.AllowedFields, field) {
			return errors.New("mutation field is not allowed")
		}
	}
	for _, field := range fields.RequiredFields {
		if _, ok := object[field]; !ok {
			return errors.New("required mutation field missing")
		}
	}
	return nil
}

func mutationTemplate(template, variable string) bool {
	if !rootField(variable) || len(template) > 4096 || !strings.HasPrefix(template, "/") || strings.ContainsAny(template, "?#%\\") || strings.Count(template, "{") != 1 || strings.Count(template, "}") != 1 {
		return false
	}
	found := false
	for _, segment := range strings.Split(template, "/") {
		if segment == "{"+variable+"}" {
			found = true
		}
	}
	concrete := strings.ReplaceAll(template, "{"+variable+"}", "token")
	u, err := url.Parse(concrete)
	return found && err == nil && u.Host == "" && u.Scheme == "" && u.Path == concrete && path.Clean(concrete) == concrete && !strings.Contains(concrete, "//") && validText(concrete, 4096)
}

func validateMutationPolicy(c capability, fields *fieldConstraintsPolicy, binding *scopeBindingPolicy) error {
	if err := validateFieldConstraints(fields); err != nil {
		return err
	}
	jsonWrite := c.Request.Body == "json" && c.Request.MaxBytes > 0
	emptyWrite := c.Request.Body == "none" && c.Request.MaxBytes == 0 && len(fields.AllowedFields) == 0 && len(fields.RequiredFields) == 0
	if !unsafeMutationMethod(c.Method) || c.Method == "" || !jsonWrite && !emptyWrite {
		return errors.New("unsupported constrained mutation")
	}
	if binding == nil {
		if c.RecordScope != nil && c.RecordScope.Transport == pepMutationTransport {
			return errors.New("PEP mutation requires scope binding")
		}
		return nil
	}
	if !((c.Method == http.MethodPost || c.Method == http.MethodPatch) && jsonWrite || c.Method == http.MethodDelete && emptyWrite) {
		return errors.New("unsupported scoped mutation method/body")
	}
	p := c.RecordScope
	if c.AccessMode != "authorized" || c.Request.Authorization != "service-token" || c.Resource == nil || c.Resource.ID.Kind != "constant" || c.Resource.ID.Value == "" || c.Query.Mode != "none" || len(c.Query.Parameters) != 0 || c.Batch != nil || c.ResponseAuthorization != nil || c.OrganizationContext == "optional" || p == nil {
		return errors.New("invalid PEP mutation capability")
	}
	// The shared projection validator owns the public field/status contract.
	if projection := c.ResponseProjection; projection != nil && (c.Method == http.MethodDelete || projection.RecordPointer == nil || *projection.RecordPointer != "" || projection.ListItemsPointer != nil || len(projection.EnvelopeFields) != 0) {
		return errors.New("mutation projection must select one root object")
	}
	if p.Transport != pepMutationTransport || !p.Mutation || p.Grammar != "json" || p.RowKey != binding.ParentField || len(p.AllowedFields) != 1 || p.AllowedFields[0] != binding.ParentField || p.MaxIDs == 0 || p.MaxIDs > 5000 || p.TokenLength == 0 || p.TokenLength > 256 || p.TokenFormat != "lowerAsciiAlnum" || p.ScopeHeader != "" || p.ScopeParameter != "" || p.ScopeReference != "" || p.FilterParameter != "" || p.MaxFilterBytes != 0 || p.SortParameter != "" || p.Pagination != nil || p.ProjectionParameter != "" || len(p.ContextParameters) != 0 || p.MaxExpressions != 0 || p.MaxEncodedURLBytes != 0 {
		return errors.New("invalid PEP mutation scope")
	}
	if binding.Domain == "" || fields.Domain != binding.Domain || !validText(binding.Domain, 128) || !rootField(binding.IdentityField) || !rootField(binding.ParentField) || binding.IdentityField == binding.ParentField || !binding.Invariants.ParentImmutableInDomain || !binding.Invariants.ServerAssignedIdentityInDomain || !binding.Invariants.PEPOnlyUntrustedWriters || containsField(fields.AllowedFields, binding.IdentityField) {
		return errors.New("unsupported mutation domain invariants or identity write")
	}
	if denial := binding.DenialResponse; denial != nil {
		var body map[string]json.RawMessage
		admitted := false
		for _, status := range c.Response.ErrorStatuses {
			admitted = admitted || status == 404
		}
		if binding.Source != "lookup" || denial.Status != 404 || !admitted || len(denial.Body) > 4096 || !utf8.Valid(denial.Body) || rejectDuplicateJSONKeys(denial.Body) != nil || json.Unmarshal(denial.Body, &body) != nil || body == nil {
			return errors.New("invalid foreign-parent denial policy")
		}
	}
	if c.Method == http.MethodPost {
		if binding.Source != "body" || binding.PathVariable != "" || binding.LookupPathTemplate != "" || binding.LookupQuery != "" || binding.MaxLookupBytes != 0 || !containsField(fields.RequiredFields, binding.ParentField) || strings.ContainsAny(c.PathTemplate, "{}") {
			return errors.New("create requires a body parent and server-assigned identity")
		}
		return nil
	}
	if binding.Source != "lookup" || containsField(fields.AllowedFields, binding.ParentField) || binding.MaxLookupBytes == 0 || binding.MaxLookupBytes > 1<<20 || !mutationTemplate(binding.LookupPathTemplate, binding.PathVariable) || !mutationTemplate(c.PathTemplate, binding.PathVariable) || len(binding.LookupQuery) > 4096 {
		return errors.New("update/delete requires immutable identity and parent lookup")
	}
	query, err := url.ParseQuery(binding.LookupQuery)
	if err != nil || query.Encode() != binding.LookupQuery {
		return errors.New("noncanonical fixed lookup query")
	}
	for key, values := range query {
		if !rootField(key) || len(values) != 1 || !validText(values[0], 4096) || strings.ContainsAny(values[0], "{}") {
			return errors.New("invalid fixed lookup query")
		}
	}
	return nil
}

func unsafeMutationMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

// The complete digest-bound catalog is the only domain inventory, including aliases.
func validateMutationCatalog(caps []capability) error {
	opted := false
	for _, c := range caps {
		opted = opted || c.Request.ScopeBinding != nil
	}
	type profile struct {
		identity, parent, format string
		width                    uint64
	}
	profiles := map[string]profile{}
	seen := map[string]bool{}
	for _, c := range caps {
		if seen[c.CapabilityID] {
			return errors.New("duplicate mutation catalog capability")
		}
		seen[c.CapabilityID] = true
		fields, binding := c.Request.FieldConstraints, c.Request.ScopeBinding
		if opted && unsafeMutationMethod(c.Method) && (fields == nil || fields.Domain == "") {
			return errors.New("unsafe route requires field constraints and a domain")
		}
		if fields != nil || binding != nil {
			if err := validateMutationPolicy(c, fields, binding); err != nil {
				return err
			}
		}
		if binding != nil {
			scope := c.RecordScope
			current := profile{binding.IdentityField, binding.ParentField, scope.TokenFormat, scope.TokenLength}
			if previous, ok := profiles[binding.Domain]; ok && previous != current {
				return errors.New("conflicting mutation profiles in resource domain")
			}
			profiles[binding.Domain] = current
		}
	}
	for _, c := range caps {
		if !unsafeMutationMethod(c.Method) || c.Request.FieldConstraints == nil {
			continue
		}
		if _, protected := profiles[c.Request.FieldConstraints.Domain]; protected && c.Request.ScopeBinding == nil {
			return errors.New("unbound unsafe route bypasses protected resource domain")
		}
	}
	return nil
}

// The callback owns fixed-origin GET/status/redirect/credential policy, not authorization.
type mutationLookup func(context.Context, string, string, uint64) (io.ReadCloser, error)

type mutationProof struct {
	Identity string
	Parent   string
}

var errMutationParentDenied = errors.New("well-formed foreign mutation parent")

func checkMutationLease(authorizedUntil time.Time, now func() time.Time) error {
	if now == nil || authorizedUntil.IsZero() || !now().Before(authorizedUntil) {
		return errors.New("mutation permit expired")
	}
	return nil
}

// Call only after the original mutation Grant allow has been fully verified.
// shortcut: live writers cannot reparent or restore IDs, mutable domains need a different protocol.
func prepareScopeMutation(ctx context.Context, c capability, fields *fieldConstraintsPolicy, binding *scopeBindingPolicy, body []byte, variables map[string]string, scope *recordScope, authorizedUntil time.Time, lookup mutationLookup, now func() time.Time) (*mutationProof, error) {
	checkLease := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return checkMutationLease(authorizedUntil, now)
	}
	if err := checkLease(); err != nil {
		return nil, err
	}
	if err := validateMutationPolicy(c, fields, binding); err != nil {
		return nil, err
	}
	if binding == nil || scope == nil || len(scope.IDs) == 0 || uint64(len(scope.IDs)) > c.RecordScope.MaxIDs {
		return nil, errors.New("missing or empty mutation scope")
	}
	if len(scope.Digest) != len("sha256:")+64 {
		return nil, errors.New("invalid mutation scope digest")
	}
	previous := ""
	size := 0
	for _, id := range scope.IDs {
		if !fixedScopeToken(id, c.RecordScope.TokenLength) || id <= previous {
			return nil, errors.New("invalid mutation scope IDs")
		}
		size += len(id) + 3
		if size > 48<<10 {
			return nil, errors.New("mutation scope exceeds byte bound")
		}
		previous = id
	}
	encoded, err := json.Marshal(scope)
	if err != nil || len(encoded) > 48<<10 || scope.Digest != scopeIDsDigest(scope.IDs) {
		return nil, errors.New("invalid mutation scope digest or bytes")
	}
	if err := validateMutationFields(body, fields, c.Request.MaxBytes); err != nil {
		return nil, err
	}
	proof := &mutationProof{}
	var object map[string]json.RawMessage
	if binding.Source == "body" {
		object, err = mutationObject(body)
	} else {
		identity := variables[binding.PathVariable]
		if !fixedScopeToken(identity, c.RecordScope.TokenLength) || lookup == nil {
			return nil, errors.New("invalid requested identity or missing lookup")
		}
		if err := checkLease(); err != nil {
			return nil, err
		}
		lookupPath := strings.ReplaceAll(binding.LookupPathTemplate, "{"+binding.PathVariable+"}", identity)
		reader, lookupErr := lookup(ctx, lookupPath, binding.LookupQuery, binding.MaxLookupBytes)
		if lookupErr != nil {
			if reader != nil {
				_ = reader.Close()
			}
			if err := checkLease(); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("mutation metadata lookup: %w", lookupErr)
		}
		if reader == nil {
			return nil, errors.New("missing mutation metadata body")
		}
		data, readErr := io.ReadAll(io.LimitReader(reader, int64(binding.MaxLookupBytes)+1))
		closeErr := reader.Close()
		if err := checkLease(); err != nil {
			return nil, err
		}
		if readErr != nil || closeErr != nil || uint64(len(data)) > binding.MaxLookupBytes {
			return nil, errors.New("invalid or oversized mutation metadata body")
		}
		object, err = mutationObject(data)
		if err == nil && (json.Unmarshal(object[binding.IdentityField], &proof.Identity) != nil || proof.Identity != identity) {
			return nil, errors.New("metadata identity does not match requested identity")
		}
	}
	if err != nil {
		return nil, err
	}
	parent := object[binding.ParentField]
	if json.Unmarshal(parent, &proof.Parent) != nil || !fixedScopeToken(proof.Parent, c.RecordScope.TokenLength) {
		return nil, errors.New("mutation parent outside permitted scope")
	}
	if err := checkLease(); err != nil {
		return nil, err
	}
	if !containsField(scope.IDs, proof.Parent) {
		if binding.Source == "lookup" {
			return nil, errMutationParentDenied
		}
		return nil, errors.New("mutation parent outside permitted scope")
	}
	return proof, nil
}
