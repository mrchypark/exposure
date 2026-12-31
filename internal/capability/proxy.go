// Package capability implements Exposure's provider-neutral HTTP PEP.  It has
// no collection, operation, or provider-specific knowledge: Grant's active
// immutable catalog is the only route contract.
package capability

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/mrchypark/exposure/internal/config"
	"github.com/mrchypark/exposure/internal/contracts"
	"github.com/mrchypark/exposure/internal/sink"
	"github.com/mrchypark/exposure/pkg/pdpbackend"
)

const credentialDomain = "grant.http-capability.provider-credential.v1"

const (
	maxAuthnPeers = 4096
	authnPeerTTL  = time.Hour
)

type catalog struct {
	SchemaVersion     uint64             `json:"schemaVersion"`
	ProviderID        string             `json:"providerId"`
	PepClientID       string             `json:"pepClientId"`
	Generation        uint64             `json:"generation"`
	CatalogDigest     string             `json:"catalogDigest"`
	Capabilities      []capability       `json:"capabilities"`
	ResponseResources []responseResource `json:"responseResources,omitempty"`
	IssuedAt          string             `json:"issuedAt"`
	ExpiresAt         string             `json:"expiresAt"`
	AuthorizationMode string             `json:"authorizationMode,omitempty"`
	PepPolicyRevision int64              `json:"pepPolicyRevision,omitempty"`
	expiresAtRaw      string
	expiresAt         time.Time
}

func (c *catalog) UnmarshalJSON(b []byte) error {
	type wire catalog
	var out wire
	if err := strictJSON(b, &out); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	_, mode := fields["authorizationMode"]
	_, revision := fields["pepPolicyRevision"]
	for key := range fields {
		if (strings.EqualFold(key, "authorizationMode") && key != "authorizationMode") || (strings.EqualFold(key, "pepPolicyRevision") && key != "pepPolicyRevision") {
			return errors.New("invalid PEP policy spelling")
		}
	}
	if mode != revision || mode && (out.AuthorizationMode != "user" || out.PepPolicyRevision <= 0) {
		return errors.New("invalid PEP policy")
	}
	*c = catalog(out)
	return nil
}

type capability struct {
	CapabilityID          string                       `json:"capabilityId"`
	Version               uint64                       `json:"version"`
	Enabled               bool                         `json:"enabled"`
	AccessMode            string                       `json:"accessMode"`
	Method                string                       `json:"method"`
	PathTemplate          string                       `json:"pathTemplate"`
	ActionID              *string                      `json:"actionId"`
	Resource              *resource                    `json:"resource"`
	Query                 queryPolicy                  `json:"query"`
	Request               requestPolicy                `json:"request"`
	Response              responsePolicy               `json:"response"`
	ContractDigest        string                       `json:"contractDigest"`
	PathParameters        []pathParameter              `json:"pathParameters,omitempty"`
	RecordScope           *recordScopePolicy           `json:"recordScope,omitempty"`
	Batch                 *batchPolicy                 `json:"batch,omitempty"`
	ResponseAuthorization *responseAuthorizationPolicy `json:"responseAuthorization,omitempty"`
	OrganizationContext   string                       `json:"organizationContext,omitempty"`
}

// Omission retains the original required-organization contract and digest.
// Explicit policy must have exactly this spelling and a supported string value;
// encoding/json otherwise accepts case aliases and null for a string field.
func (c *capability) UnmarshalJSON(b []byte) error {
	if err := rejectDuplicateJSONKeys(b); err != nil {
		return err
	}
	type wire capability
	var out wire
	if err := strictJSON(b, &out); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	for key := range fields {
		if strings.EqualFold(key, "organizationContext") {
			if key != "organizationContext" || (out.OrganizationContext != "required" && out.OrganizationContext != "optional") {
				return errors.New("invalid organization context policy")
			}
		}
	}
	*c = capability(out)
	return nil
}

type pathParameter struct {
	Name     string `json:"name"`
	Format   string `json:"format"`
	MaxBytes uint64 `json:"maxBytes"`
}
type resource struct {
	Type string    `json:"type"`
	ID   extractor `json:"id"`
}
type extractor struct {
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	Pointer string `json:"pointer,omitempty"`
	Format  string `json:"format,omitempty"`
	Value   string `json:"value,omitempty"`
}
type queryPolicy struct {
	Mode       string       `json:"mode"`
	Parameters []queryParam `json:"parameters,omitempty"`
}
type queryParam struct {
	Name     string `json:"name"`
	Format   string `json:"format"`
	Required bool   `json:"required"`
	MaxBytes uint64 `json:"maxBytes,omitempty"`
	Repeated bool   `json:"repeated,omitempty"`
}
type requestPolicy struct {
	Body           string   `json:"body"`
	MaxBytes       uint64   `json:"maxBytes"`
	ForwardHeaders []string `json:"forwardHeaders"`
	Authorization  string   `json:"authorization,omitempty"`
	ContentTypes   []string `json:"contentTypes,omitempty"`
}
type responsePolicy struct {
	MaxBytes       uint64   `json:"maxBytes"`
	ForwardHeaders []string `json:"forwardHeaders"`
	Redirects      string   `json:"redirects"`
	ErrorStatuses  []int    `json:"errorStatuses,omitempty"`
}

type Proxy struct {
	cfg             config.ProxyConfig
	grant           string
	origin          *url.URL
	http            *http.Client
	learner         *grpcLearner
	backend         pdpbackend.Backend
	sink            atomic.Pointer[sink.Sink]
	sem             chan struct{}
	mu              sync.RWMutex
	active          *catalog
	limiter         *authnLimiter
	wwwAuthenticate string
}

// SetBackend attaches an in-process or custom PDP backend to the proxy.
// Must be called before serving requests.
func (p *Proxy) SetBackend(b pdpbackend.Backend) {
	p.backend = b
}

// CloseBackend closes the attached PDP backend if any.
func (p *Proxy) CloseBackend() error {
	if p.backend != nil {
		return p.backend.Close()
	}
	return nil
}

// SetSink attaches an optional asynchronous event sink to the proxy.
// Passing nil disables event emission. Safe for concurrent calls.
func (p *Proxy) SetSink(s *sink.Sink) {
	p.sink.Store(s)
}

type tokenBucket struct {
	tokens  float64
	updated time.Time
}
type authnLimiter struct {
	mu                           sync.Mutex
	key                          []byte
	global                       tokenBucket
	peers                        map[string]tokenBucket
	globalCapacity, peerCapacity float64
	globalRefill, peerRefill     time.Duration
	lastPrune                    time.Time
}

func New(cfg config.ProxyConfig, grant string, h *http.Client, maxConcurrent int) (*Proxy, error) {
	if err := cfg.ValidateUpstreamAuthorization(); err != nil {
		return nil, err
	}
	if err := cfg.ValidateOAuthProtectedResourceMetadataURL(); err != nil {
		return nil, err
	}
	origin, err := url.Parse(cfg.Origin)
	if err != nil {
		return nil, err
	}
	wwwAuth := "Bearer"
	if cfg.OAuthProtectedResourceMetadataURL != "" {
		wwwAuth = fmt.Sprintf("Bearer resource_metadata=%q", cfg.OAuthProtectedResourceMetadataURL)
	}
	return &Proxy{cfg: cfg, grant: strings.TrimRight(grant, "/"), origin: origin, http: h, sem: make(chan struct{}, maxConcurrent), limiter: &authnLimiter{key: []byte(cfg.AuthnLimiterKey), peers: map[string]tokenBucket{}, globalCapacity: float64(cfg.PublicAuthnGlobalCapacity), peerCapacity: float64(cfg.PublicAuthnPeerCapacity), globalRefill: cfg.PublicAuthnGlobalRefill, peerRefill: cfg.PublicAuthnPeerRefill}, wwwAuthenticate: wwwAuth}, nil
}

// Refresh only replaces a catalog after all immutable bindings were checked.
func (p *Proxy) Refresh(ctx context.Context) error {
	if p.backend != nil {
		b, err := p.backend.HTTPCatalog(ctx, p.cfg.ProviderID)
		if err != nil {
			return err
		}
		return p.acceptCatalog(b)
	}
	if p.learner != nil {
		b, err := p.learner.catalog(ctx, p.cfg.ProviderID, p.cfg.AppAuthKey)
		if err != nil {
			return err
		}
		return p.acceptCatalog(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.grant+"/api/v2/http-capabilities/catalog/"+url.PathEscape(p.cfg.ProviderID), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Grant-App-Auth-Key", p.cfg.AppAuthKey)
	resp, err := p.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("catalog status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	return p.acceptCatalog(b)
}
func (p *Proxy) acceptCatalog(b []byte) error {
	if err := rejectDuplicateJSONKeys(b); err != nil {
		return err
	}
	var c catalog
	if err := strictJSON(b, &c); err != nil {
		return err
	}
	if err := p.validateCatalog(&c); err != nil {
		return err
	}
	p.mu.Lock()
	p.active = &c
	p.mu.Unlock()
	return nil
}
func (p *Proxy) validateCatalog(c *catalog) error {
	if c.AuthorizationMode == "user" {
		if c.PepPolicyRevision <= 0 {
			return errors.New("unsupported user policy")
		}
	} else if c.AuthorizationMode != "" || c.PepPolicyRevision != 0 {
		return errors.New("invalid application policy")
	}
	if c.SchemaVersion != 1 || c.ProviderID != p.cfg.ProviderID || c.PepClientID != p.cfg.PepClientID || c.CatalogDigest != p.cfg.ExpectedCatalogDigest || !contracts.IsDigest(c.CatalogDigest) {
		return errors.New("catalog binding mismatch")
	}
	exp, err := time.Parse(time.RFC3339, c.ExpiresAt)
	if err != nil || !exp.After(time.Now().UTC()) {
		return errors.New("catalog expired")
	}
	c.expiresAtRaw = c.ExpiresAt
	c.expiresAt = exp
	seen := map[string]bool{}
	for _, cap := range c.Capabilities {
		if cap.Enabled {
			service := p.cfg.AuthorizationMode == "service-token"
			if service && (cap.AccessMode != "authorized" || cap.Request.Authorization != "service-token") || !service && cap.Request.Authorization == "service-token" {
				return errors.New("catalog upstream authorization mode mismatch")
			}
		}
		if err := validateCapability(cap); err != nil || cap.Response.MaxBytes > uint64(p.cfg.MaxResponseBytes) {
			if err == nil {
				err = errors.New("capability response exceeds configured bound")
			}
			return err
		}
		if cap.ContractDigest != capabilityDigest(cap) {
			return errors.New("capability contract digest mismatch")
		}
		if cap.Enabled {
			k := cap.Method + "\x00" + cap.PathTemplate
			if seen[k] {
				return errors.New("duplicate capability template")
			}
			seen[k] = true
		}
	}
	if c.CatalogDigest != catalogDigest(c) {
		return errors.New("catalog digest mismatch")
	}
	if err := validateBatchCatalog(c); err != nil {
		return err
	}
	if err := validateResponseAuthorization(c); err != nil {
		return err
	}
	return nil
}
func validateCapability(c capability) error {
	if c.OrganizationContext != "" && (c.AccessMode != "authorized" || (c.OrganizationContext != "required" && c.OrganizationContext != "optional")) {
		return errors.New("unsupported organization context policy")
	}
	if c.OrganizationContext == "optional" && (c.RecordScope != nil || c.ResponseAuthorization != nil) {
		return errors.New("scoped and response-reference authorization require organization context")
	}
	if c.Request.Authorization != "" && c.Request.Authorization != "forward-user" && c.Request.Authorization != "service-token" {
		return errors.New("unsupported upstream authorization mode")
	}
	if c.AccessMode == "public_authn" && c.Request.Authorization == "service-token" {
		return errors.New("public authentication cannot carry a service credential")
	}
	if c.CapabilityID == "" || c.Version == 0 || c.Method == "" || !strings.HasPrefix(c.PathTemplate, "/") || !contracts.IsDigest(c.ContractDigest) {
		return errors.New("invalid capability")
	}
	if path.Clean(c.PathTemplate) != c.PathTemplate || strings.Contains(c.PathTemplate, "//") || strings.ContainsAny(c.PathTemplate, "\\\x00") {
		return errors.New("noncanonical capability path")
	}
	if c.AccessMode != "public_authn" && c.AccessMode != "authorized" {
		return errors.New("unsupported access mode")
	}
	if c.AccessMode == "authorized" && (c.ActionID == nil || c.Resource == nil) {
		return errors.New("authorized capability missing policy")
	}
	if c.Request.Body != "none" && c.Request.Body != "json" && c.Request.Body != "opaque" && c.Request.Body != "multipart" {
		return errors.New("unsupported body policy")
	}
	if err := validateRecordScope(c); err != nil {
		return err
	}
	if err := validateTransportPolicy(c); err != nil {
		return err
	}
	if c.Response.Redirects != "deny" || c.Response.MaxBytes == 0 {
		return errors.New("unsupported response policy")
	}
	previous := 0
	for _, status := range c.Response.ErrorStatuses {
		if (status != 304 && (status < 400 || status > 599)) || status <= previous {
			return errors.New("error statuses must be sorted unique HTTP errors")
		}
		previous = status
	}
	return nil
}

// Grant uses serde_json over these exact structs, not JCS.  Go's struct field
// order matches CanonicalGeneration/HttpCapability and is deliberately kept
// explicit so a catalog altered in transit cannot be accepted on its pin alone.
func catalogDigest(c *catalog) string {
	v := struct {
		SchemaVersion     uint64             `json:"schemaVersion"`
		ProviderID        string             `json:"providerId"`
		Generation        uint64             `json:"generation"`
		Capabilities      []capability       `json:"capabilities"`
		ResponseResources []responseResource `json:"responseResources,omitempty"`
	}{c.SchemaVersion, c.ProviderID, c.Generation, c.Capabilities, c.ResponseResources}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return shaBytes(b)
}
func capabilityDigest(c capability) string {
	// Grant serializes HttpCapability into serde_json::Value, removes
	// contractDigest, then serializes that Value. serde_json's default Value
	// map is lexicographically ordered. encoding/json has the same map-key
	// ordering, including nested maps, while preserving the null fields that
	// the typed capability serialization emitted.
	b, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&raw); err != nil {
		return ""
	}
	delete(raw, "contractDigest")
	v := make(map[string]any, len(raw))
	for key, value := range raw {
		// UseNumber preserves uint64 fields above JavaScript's 2^53 range
		// while converting nested objects to lexicographically sorted maps.
		part := json.NewDecoder(bytes.NewReader(value))
		part.UseNumber()
		var decoded any
		if err := part.Decode(&decoded); err != nil {
			return ""
		}
		v[key] = decoded
	}
	b, err = json.Marshal(v)
	if err != nil {
		return ""
	}
	return shaBytes(b)
}
func (p *Proxy) Ready() bool {
	if p.backend != nil && !p.backend.IsFresh() {
		return false
	}
	p.mu.RLock()
	c := p.active
	p.mu.RUnlock()
	if c == nil {
		return false
	}
	exp := c.expiresAt
	if exp.IsZero() || c.expiresAtRaw != c.ExpiresAt {
		t, e := time.Parse(time.RFC3339, c.ExpiresAt)
		return e == nil && t.After(time.Now().UTC())
	}
	return exp.After(time.Now().UTC())
}
func (p *Proxy) Handler() http.Handler { return http.HandlerFunc(p.serveHTTP) }

func (p *Proxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	evSink := p.sink.Load()
	var start time.Time
	if evSink != nil {
		start = time.Now()
	}
	if r.Method == http.MethodConnect || !p.Ready() {
		errorJSON(w, http.StatusServiceUnavailable, "not_ready")
		return
	}
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		errorJSON(w, http.StatusServiceUnavailable, "overloaded")
		return
	}
	if err := validateIncomingPath(r); err != nil {
		errorJSON(w, 422, "invalid_request")
		return
	}
	p.mu.RLock()
	c := p.active
	p.mu.RUnlock()
	cap, captures := findCapability(c.Capabilities, r.Method, r.URL.EscapedPath())
	if cap == nil {
		errorJSON(w, 404, "not_found")
		return
	}
	if connectionNominatedAny(r.Header) || hasAlternateCredential(r, cap.AccessMode) {
		errorJSON(w, 422, "invalid_request")
		return
	}
	if cap.AccessMode == "public_authn" {
		if retryAfter, ok := p.limiter.allow(r.RemoteAddr, cap.CapabilityID, time.Now()); !ok {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
			errorJSON(w, http.StatusTooManyRequests, "rate_limited")
			return
		}
	}
	query, err := canonicalQuery(r.URL.RawQuery, cap.Query)
	if err != nil {
		errorJSON(w, 422, "invalid_request")
		return
	}
	expansions, err := requestedExpansion(r.URL.RawQuery, c, *cap)
	if err != nil {
		errorJSON(w, 422, "invalid_request")
		return
	}
	if err := validateScopeRequest(r.URL.RawQuery, cap.RecordScope); err != nil {
		errorJSON(w, 422, "invalid_request")
		return
	}
	// OAuth discovery can precede the first valid POST payload. A zero
	// ContentLength alone does not rule out an unknown-length body.
	if r.Method == http.MethodPost && cap.AccessMode == "authorized" &&
		p.cfg.OAuthProtectedResourceMetadataURL != "" && !hasCredential(r) &&
		r.ContentLength == 0 && len(r.TransferEncoding) == 0 && (r.Body == nil || r.Body == http.NoBody) {
		p.errorJSON(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	upstreamQuery := r.URL.RawQuery
	body, err := readBody(r, cap.Request, p.cfg.MaxRequestBytes)
	if err != nil {
		errorJSON(w, 422, "invalid_request")
		return
	}
	defer body.close()
	headers, err := forwardHeaders(r.Header, cap.Request.ForwardHeaders)
	if err != nil {
		errorJSON(w, 422, "invalid_request")
		return
	}
	resourceValue, evidence, err := extract(cap.Resource, captures, query, body.data())
	if err != nil {
		errorJSON(w, 422, "invalid_request")
		return
	}
	children, err := prepareBatch(c, *cap, r.Header.Get("Content-Type"), body)
	if err != nil {
		errorJSON(w, 422, "invalid_request")
		return
	}
	var authorizedUntil time.Time
	var actor, verifiedOrg string
	var scopeResult listAuthzState
	var proof *responseProof
	if expansions != nil {
		proof = &responseProof{requestBinding: randomBinding()}
	}
	if cap.AccessMode == "authorized" {
		if err := p.authorize(r.Context(), r, c, *cap, query, headers, body, resourceValue, evidence, &upstreamQuery, children, &authorizedUntil, proof, &actor, &verifiedOrg, &scopeResult); err != nil {
			status, code := p.writeDecisionError(w, err)
			authzDenied := status == http.StatusUnauthorized || status == http.StatusForbidden
			p.emitHTTPEvent(evSink, r, cap, captures, resourceValue, verifiedOrg, actor, status, code, authzDenied, start)
			return
		}
	} else if hasCredential(r) {
		errorJSON(w, 422, "invalid_request")
		return
	}
	if !authorizedUntil.IsZero() {
		if !authorizedUntil.After(time.Now()) {
			errorJSON(w, 502, "dependency_unavailable")
			p.emitHTTPEvent(evSink, r, cap, captures, resourceValue, verifiedOrg, actor, 502, "dependency_unavailable", false, start)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), authorizationExpiryKey{}, authorizedUntil))
	}
	if scopeResult.emptyShortCircuit && cap.RecordScope != nil && cap.RecordScope.ResponseEnvelope != nil {
		emptyBytes, err := buildSyntheticEmptyEnvelope(cap.RecordScope.ResponseEnvelope, parseListPageRequest(r.URL.RawQuery, cap.RecordScope))
		if err != nil {
			errorJSON(w, 502, "dependency_unavailable")
			p.emitHTTPEvent(evSink, r, cap, captures, resourceValue, verifiedOrg, actor, 502, "dependency_unavailable", false, start)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(emptyBytes)
		p.emitHTTPEvent(evSink, r, cap, captures, resourceValue, verifiedOrg, actor, http.StatusOK, "", false, start)
		return
	}
	if scopeResult.overflow {
		status, code, authzDenied := p.executeTier2List(w, r, c, *cap, headers, verifiedOrg, scopeResult.auth, scopeResult.snapshot, expansions)
		p.emitHTTPEvent(evSink, r, cap, captures, resourceValue, verifiedOrg, actor, status, code, authzDenied, start)
		return
	}
	// Policy evaluates decoded canonical values, but the service receives the
	// exact original query spelling and order from this same checked request.
	var responseChecks []func([]byte, http.Header, int) ([]byte, error)
	if proof != nil {
		responseChecks = append(responseChecks, func(data []byte, responseHeaders http.Header, status int) ([]byte, error) {
			if status >= 400 {
				return data, nil
			}
			if status != 200 {
				return nil, decisionError{502, "dependency_unavailable"}
			}
			media, _, err := mime.ParseMediaType(responseHeaders.Get("Content-Type"))
			if err != nil || media != "application/json" {
				return nil, decisionError{502, "dependency_unavailable"}
			}
			// Use fast in-process / omit-redaction path when omit policy or in-process backend is active.
			if (cap.ResponseAuthorization != nil && cap.ResponseAuthorization.UnauthorizedPolicy == "omit") || p.backend != nil {
				return p.enforceResponseExpansion(r.Context(), r, c, *cap, expansions, data, resourceValue, scopeResult.auth, verifiedOrg, scopeResult.snapshot)
			}
			refs, err := collectResponseReferences(c, *cap, expansions, data, resourceValue)
			if err != nil {
				return nil, decisionError{502, "dependency_unavailable"}
			}
			proof.digest = shaBytes(data)
			proof.length = uint64(len(data))
			proof.references = refs
			if err = p.authorize(r.Context(), r, c, *cap, query, headers, body, resourceValue, evidence, &upstreamQuery, nil, &authorizedUntil, proof, &actor, &verifiedOrg, nil); err != nil {
				return nil, err
			}
			if !authorizedUntil.After(time.Now()) {
				return nil, decisionError{502, "dependency_unavailable"}
			}
			return data, nil
		})
	}
	if status, code, authzDenied, meta := p.forward(w, r, *cap, upstreamQuery, headers, body, responseChecks...); true {
		p.emitHTTPEvent(evSink, r, cap, captures, resourceValue, verifiedOrg, actor, status, code, authzDenied, start, meta)
	}
}

var pathTokenTable = func() [256]bool {
	var t [256]bool
	for c := byte('a'); c <= 'z'; c++ {
		t[c] = true
	}
	for c := byte('A'); c <= 'Z'; c++ {
		t[c] = true
	}
	for c := byte('0'); c <= '9'; c++ {
		t[c] = true
	}
	t['.'] = true
	t['-'] = true
	t['_'] = true
	t[':'] = true
	return t
}()

func validateIncomingPath(r *http.Request) error {
	if r.URL.IsAbs() || r.URL.Opaque != "" {
		return errors.New("noncanonical path")
	}
	p := r.URL.Path
	n := len(p)
	if n == 0 || p[0] != '/' {
		return errors.New("noncanonical path")
	}
	if n == 1 {
		return nil
	}
	if p[n-1] == '/' {
		return errors.New("noncanonical path")
	}
	segStart := 1
	for i := 1; i <= n; i++ {
		if i == n || p[i] == '/' {
			segLen := i - segStart
			if segLen == 0 {
				return errors.New("noncanonical path")
			}
			if segLen == 1 && p[segStart] == '.' {
				return errors.New("dot path")
			}
			if segLen == 2 && p[segStart] == '.' && p[segStart+1] == '.' {
				return errors.New("dot path")
			}
			segStart = i + 1
			continue
		}
		if p[i] == '\\' || p[i] == 0 {
			return errors.New("noncanonical path")
		}
	}
	return nil
}

func splitPathInto(s string, buf []string) []string {
	if len(s) > 0 && s[0] == '/' {
		s = s[1:]
	}
	out := buf[:0]
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '/' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}

func findCapability(cs []capability, method, p string) (*capability, map[string]string) {
	var pBuf [16]string
	ps := splitPathInto(p, pBuf[:0])
	var found *capability
	var captures map[string]string
	for i := range cs {
		c := &cs[i]
		if !c.Enabled || c.Method != method {
			continue
		}
		m, ok := matchTemplateSegments(c.PathTemplate, ps, c.PathParameters)
		if !ok {
			continue
		}
		if found != nil {
			return nil, nil
		}
		found, captures = c, m
	}
	return found, captures
}

func matchTemplate(t, p string) (map[string]string, bool) {
	return matchTemplateParameters(t, p, nil)
}

func matchTemplateParameters(t, p string, parameters []pathParameter) (map[string]string, bool) {
	var pBuf [16]string
	ps := splitPathInto(p, pBuf[:0])
	return matchTemplateSegments(t, ps, parameters)
}

func matchTemplateSegments(t string, ps []string, parameters []pathParameter) (map[string]string, bool) {
	if len(t) > 0 && t[0] == '/' {
		t = t[1:]
	}
	segIdx := 0
	start := 0
	var paramCount int
	// Pass 1: verify segment count and static segments with zero allocations.
	for i := 0; i <= len(t); i++ {
		if i == len(t) || t[i] == '/' {
			if segIdx >= len(ps) {
				return nil, false
			}
			seg := t[start:i]
			if len(seg) >= 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
				paramCount++
			} else if seg != ps[segIdx] {
				return nil, false
			}
			segIdx++
			start = i + 1
		}
	}
	if segIdx != len(ps) {
		return nil, false
	}
	if paramCount == 0 {
		return map[string]string{}, true
	}
	// Pass 2: extract and validate parameters only after static segments match.
	out := make(map[string]string, paramCount)
	segIdx = 0
	start = 0
	for i := 0; i <= len(t); i++ {
		if i == len(t) || t[i] == '/' {
			seg := t[start:i]
			if len(seg) >= 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
				n := seg[1 : len(seg)-1]
				if n == "" {
					return nil, false
				}
				if _, duplicate := out[n]; duplicate {
					return nil, false
				}
				value := ps[segIdx]
				valid := validPathToken(value)
				for _, parameter := range parameters {
					if parameter.Name == n && parameter.Format == "utf8Segment" {
						decoded, err := url.PathUnescape(value)
						valid = err == nil && decoded != "" && validText(decoded, parameter.MaxBytes) && decoded != "." && decoded != ".." && !strings.ContainsAny(decoded, "/\\%")
						value = decoded
					}
				}
				if !valid {
					return nil, false
				}
				out[n] = value
			}
			segIdx++
			start = i + 1
		}
	}
	return out, true
}

func validPathToken(v string) bool {
	n := len(v)
	if n == 0 || n > 256 {
		return false
	}
	if n == 1 && v[0] == '.' {
		return false
	}
	if n == 2 && v[0] == '.' && v[1] == '.' {
		return false
	}
	for i := 0; i < n; i++ {
		if !pathTokenTable[v[i]] {
			return false
		}
	}
	return true
}
func canonicalQuery(raw string, policy queryPolicy) (string, error) {
	if strings.Contains(raw, ";") {
		return "", errors.New("semicolon")
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", err
	}
	if policy.Mode == "none" {
		if len(values) > 0 {
			return "", errors.New("unexpected query")
		}
		return "", nil
	}
	if policy.Mode != "exact" {
		return "", errors.New("unsupported query")
	}
	allowed := map[string]queryParam{}
	for _, p := range policy.Parameters {
		allowed[p.Name] = p
	}
	for name, vs := range values {
		p, ok := allowed[name]
		if !ok || (!p.Repeated && len(vs) != 1) {
			return "", errors.New("query")
		}
		for _, value := range vs {
			valid := validScalar(p.Format, value)
			if p.Format == "text" {
				valid = validText(value, p.MaxBytes)
			}
			if !valid {
				return "", errors.New("query value")
			}
		}
	}
	for _, p := range policy.Parameters {
		if p.Required && len(values[p.Name]) == 0 {
			return "", errors.New("missing query")
		}
	}
	return strings.ReplaceAll(values.Encode(), "+", "%20"), nil
}
func readJSONBody(r *http.Request, policy requestPolicy, max int64) ([]byte, error) {
	if policy.Body == "none" {
		if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
			return nil, errors.New("body")
		}
		return nil, nil
	}
	if policy.Body != "json" || policy.MaxBytes > uint64(max) {
		return nil, errors.New("body policy")
	}
	ctVals := r.Header.Values("Content-Type")
	if len(ctVals) != 1 {
		return nil, errors.New("JSON content type required")
	}
	mediaType, _, err := mime.ParseMediaType(ctVals[0])
	if err != nil || mediaType != "application/json" {
		return nil, errors.New("JSON content type required")
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, int64(policy.MaxBytes)+1))
	if err != nil || uint64(len(b)) > policy.MaxBytes {
		return nil, errors.New("body size")
	}
	if !utf8.Valid(b) {
		return nil, errors.New("invalid UTF-8 JSON")
	}
	if err := rejectDuplicateJSONKeys(b); err != nil {
		return nil, errors.New("duplicate JSON key")
	}
	var v any
	if strictJSON(b, &v) != nil {
		return nil, errors.New("json")
	}
	return b, nil
}
func forwardHeaders(h http.Header, allowed []string) (http.Header, error) {
	out := http.Header{}
	allow := map[string]bool{}
	for _, n := range allowed {
		n = http.CanonicalHeaderKey(n)
		if forbiddenHeader(n) {
			return nil, errors.New("forbidden policy")
		}
		allow[n] = true
	}
	for n, vs := range h {
		cn := http.CanonicalHeaderKey(n)
		if forbiddenHeader(cn) || strings.HasPrefix(strings.ToLower(cn), "x-forwarded-") || strings.HasPrefix(strings.ToLower(cn), "x-grant-") {
			continue
		}
		if allow[cn] {
			if len(vs) != 1 {
				return nil, errors.New("header duplicate")
			}
			out[cn] = append([]string(nil), vs...)
		}
	}
	if connectionNominatedAny(h) {
		return nil, errors.New("connection auth")
	}
	return out, nil
}
func connectionNominatedAny(h http.Header) bool {
	for _, v := range h.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			if strings.TrimSpace(token) != "" {
				return true
			}
		}
	}
	return false
}
func hasAlternateCredential(r *http.Request, accessMode string) bool {
	seenMCPSession := false
	for n, values := range r.Header {
		lower := strings.ToLower(n)
		if lower == "mcp-session-id" {
			if accessMode != "authorized" || seenMCPSession || len(values) != 1 || strings.Contains(values[0], ",") {
				return true
			}
			seenMCPSession = true
			continue
		}
		if lower == "authorization" {
			continue
		}
		if strings.Contains(lower, "authorization") || strings.Contains(lower, "token") || strings.Contains(lower, "api-key") || strings.Contains(lower, "apikey") || strings.Contains(lower, "secret") || strings.Contains(lower, "password") || strings.Contains(lower, "session") || lower == "cookie" {
			return true
		}
	}
	return r.URL.Query().Get("access_token") != "" || r.URL.Query().Get("token") != ""
}
func forbiddenHeader(n string) bool {
	switch strings.ToLower(n) {
	case "authorization", "proxy-authorization", "host", "connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "forwarded", "content-length", "cookie", "set-cookie":
		return true
	}
	return false
}
func extract(res *resource, captures map[string]string, query string, body []byte) (string, map[string]string, error) {
	if res == nil {
		return "", map[string]string{"kind": "constant", "canonicalValue": ""}, nil
	}
	e := res.ID
	var v string
	ev := map[string]string{"kind": e.Kind}
	switch e.Kind {
	case "pathSegment":
		v = captures[e.Name]
		ev["name"] = e.Name
	case "queryScalar":
		q, _ := url.ParseQuery(query)
		v = q.Get(e.Name)
		ev["name"] = e.Name
	case "constant":
		v = e.Value
	case "jsonPointer":
		var x any
		if strictJSON(body, &x) != nil {
			return "", nil, errors.New("json")
		}
		var ok bool
		v, ok = jsonPointerScalar(x, e.Pointer)
		if !ok {
			return "", nil, errors.New("pointer")
		}
		ev["name"] = e.Pointer
	default:
		return "", nil, errors.New("extractor")
	}
	if !validScalar(e.Format, v) {
		return "", nil, errors.New("scalar")
	}
	ev["canonicalValue"] = v
	return v, ev, nil
}
func jsonPointerScalar(v any, pointer string) (string, bool) {
	if !strings.HasPrefix(pointer, "/") {
		return "", false
	}
	cur := v
	for _, s := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = m[strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")]
		if !ok {
			return "", false
		}
	}
	switch x := cur.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	default:
		return "", false
	}
}
func validScalar(format, v string) bool {
	if format == "bool" {
		return v == "true" || v == "false"
	}
	if format == "uint" {
		if v == "" || len(v) > 10 || len(v) > 1 && v[0] == '0' {
			return false
		}
		for _, c := range []byte(v) {
			if c < '0' || c > '9' {
				return false
			}
		}
		_, err := strconv.ParseUint(v, 10, 32)
		return err == nil
	}
	if format == "asciiToken" {
		return validPathToken(v)
	}
	if v == "" || len(v) > 512 {
		return false
	}
	switch format {
	case "pocketbaseId":
		if len(v) != 15 {
			return false
		}
	case "uuid":
		if len(v) != 36 {
			return false
		}
	case "xid":
		if len(v) != 20 {
			return false
		}
	case "slug", "":
	default:
		return false
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

type listAuthzState struct {
	auth              string
	overflow          bool
	emptyShortCircuit bool
	snapshot          *pdpbackend.ScopeSnapshot
}

func (p *Proxy) authorize(ctx context.Context, r *http.Request, c *catalog, cap capability, query string, headers http.Header, body *preparedBody, resourceID string, evidence map[string]string, upstreamQuery *string, children []batchChild, authorizedUntil *time.Time, proof *responseProof, actorOut, orgOut *string, listState *listAuthzState) error {
	auth, org, err := extractBearerAndOrg(r, cap.OrganizationContext == "optional")
	if err != nil {
		return decisionError{http.StatusUnauthorized, "unauthorized"}
	}
	if listState != nil {
		listState.auth = auth
	}
	requestBinding := randomBinding()
	if proof != nil {
		requestBinding = proof.requestBinding
	}
	queryDigest := shaText(query)
	headerDigest := shaText(canonicalHeaders(headers))
	bodyDigest := body.digest()
	credentialDigest := credentialDigest(auth)
	wire := map[string]any{"providerId": p.cfg.ProviderID, "pepClientId": p.cfg.PepClientID, "catalogGeneration": c.Generation, "catalogDigest": c.CatalogDigest, "capabilityId": cap.CapabilityID, "capabilityVersion": cap.Version, "contractDigest": cap.ContractDigest, "method": cap.Method, "canonicalPath": r.URL.EscapedPath(), "canonicalQuery": query, "canonicalQueryDigest": queryDigest, "forwardedHeaderDigest": headerDigest, "bodyDigest": bodyDigest, "bodyLength": body.length(), "providerCredentialDigest": credentialDigest, "resourceEvidence": evidence, "resourceType": cap.Resource.Type, "resourceId": resourceID, "requestBinding": requestBinding}
	if c.AuthorizationMode == "user" {
		wire["wireVersion"] = 2
		wire["pepPolicyRevision"] = c.PepPolicyRevision
	}
	batchDigest := ""
	if cap.Batch != nil {
		batchDigest = batchChildrenDigest(children)
		wire["batchChildren"] = children
		wire["batchDigest"] = batchDigest
	}
	responseDigest, refsDigest := "", ""
	var responseLength uint64
	if proof != nil && proof.digest != "" {
		responseDigest = proof.digest
		responseLength = proof.length
		refsDigest = responseReferencesDigest(proof.references)
		wire["responseDigest"] = responseDigest
		wire["responseLength"] = responseLength
		wire["responseReferencesDigest"] = refsDigest
		wire["responseReferences"] = proof.references
	}
	b, err := json.Marshal(wire)
	if err != nil {
		return err
	}
	var out []byte
	if p.backend != nil {
		var statusCode int
		out, statusCode, err = p.backend.DecideHTTP(ctx, b, auth, org)
		if statusCode == 401 {
			return decisionError{401, "unauthorized"}
		}
		if statusCode == 403 {
			return decisionError{403, "forbidden"}
		}
		if err != nil {
			return decisionError{502, "dependency_unavailable"}
		}
	} else if p.learner != nil {
		var statusCode int
		out, statusCode, err = p.learner.decide(ctx, b, auth, org, p.cfg.AppAuthKey)
		if statusCode == 401 {
			return decisionError{401, "unauthorized"}
		}
		if statusCode == 403 {
			return decisionError{403, "forbidden"}
		}
		if err != nil {
			return decisionError{502, "dependency_unavailable"}
		}
	} else {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.grant+"/api/v2/http-capabilities/decide", bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", auth)
		if org != "" {
			req.Header.Set("X-Organization-ID", org)
		}
		req.Header.Set("X-Grant-App-Auth-Key", p.cfg.AppAuthKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := p.http.Do(req)
		if err != nil {
			return decisionError{http.StatusBadGateway, "dependency_unavailable"}
		}
		defer resp.Body.Close()
		if resp.StatusCode == 401 {
			return decisionError{401, "unauthorized"}
		}
		if resp.StatusCode == 403 {
			return decisionError{403, "forbidden"}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return decisionError{502, "dependency_unavailable"}
		}
		out, err = io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if err != nil {
			return decisionError{502, "dependency_unavailable"}
		}
	}
	var d struct {
		WireVersion              json.RawMessage `json:"wireVersion,omitempty"`
		PepPolicyRevision        json.RawMessage `json:"pepPolicyRevision,omitempty"`
		Allowed                  bool            `json:"allowed"`
		Reason                   string          `json:"reason"`
		ProviderID               string          `json:"providerId"`
		PepClientID              string          `json:"pepClientId"`
		CatalogGeneration        uint64          `json:"catalogGeneration"`
		CatalogDigest            string          `json:"catalogDigest"`
		CapabilityID             string          `json:"capabilityId"`
		CapabilityVersion        uint64          `json:"capabilityVersion"`
		ContractDigest           string          `json:"contractDigest"`
		ActionID                 string          `json:"actionId"`
		ResourceType             string          `json:"resourceType"`
		ResourceID               string          `json:"resourceId"`
		Method                   string          `json:"method"`
		CanonicalPath            string          `json:"canonicalPath"`
		CanonicalQueryDigest     string          `json:"canonicalQueryDigest"`
		ForwardedHeaderDigest    string          `json:"forwardedHeaderDigest"`
		BodyDigest               string          `json:"bodyDigest"`
		BodyLength               int64           `json:"bodyLength"`
		ProviderCredentialDigest string          `json:"providerCredentialDigest"`
		ProviderSubject          string          `json:"providerSubject"`
		ProviderAudience         string          `json:"providerAudience"`
		RequestBinding           string          `json:"requestBinding"`
		PrincipalDigest          string          `json:"principalDigest"`
		IssuedAt                 string          `json:"issuedAt"`
		ExpiresAt                string          `json:"expiresAt"`
		RecordScope              *recordScope    `json:"recordScope,omitempty"`
		BatchDigest              string          `json:"batchDigest,omitempty"`
		ResponseDigest           string          `json:"responseDigest,omitempty"`
		ResponseLength           uint64          `json:"responseLength,omitempty"`
		ResponseReferencesDigest string          `json:"responseReferencesDigest,omitempty"`
	}
	if rejectDuplicateJSONKeys(out) != nil || strictJSON(out, &d) != nil {
		return decisionError{502, "dependency_unavailable"}
	}
	if aliased, fallback := hasCaseAliasedPolicyKey(out); aliased {
		return decisionError{502, "dependency_unavailable"}
	} else if fallback {
		var responseFields map[string]json.RawMessage
		if json.Unmarshal(out, &responseFields) != nil {
			return decisionError{502, "dependency_unavailable"}
		}
		for key := range responseFields {
			if (strings.EqualFold(key, "wireVersion") && key != "wireVersion") || (strings.EqualFold(key, "pepPolicyRevision") && key != "pepPolicyRevision") {
				return decisionError{502, "dependency_unavailable"}
			}
		}
	}
	if c.AuthorizationMode == "user" {
		var version, revision int64
		if json.Unmarshal(d.WireVersion, &version) != nil || version != 2 || json.Unmarshal(d.PepPolicyRevision, &revision) != nil || revision != c.PepPolicyRevision {
			return decisionError{502, "dependency_unavailable"}
		}
	} else if len(d.WireVersion) != 0 || len(d.PepPolicyRevision) != 0 {
		return decisionError{502, "dependency_unavailable"}
	}
	if d.BatchDigest != batchDigest {
		return decisionError{502, "dependency_unavailable"}
	}
	if d.ResponseDigest != responseDigest || d.ResponseLength != responseLength || d.ResponseReferencesDigest != refsDigest {
		return decisionError{502, "dependency_unavailable"}
	}
	if d.Reason == "" || d.ActionID != *cap.ActionID || d.ResourceType != cap.Resource.Type || d.ResourceID != resourceID || !contracts.IsPrincipalDigest(d.PrincipalDigest) || d.ProviderID != p.cfg.ProviderID || d.PepClientID != p.cfg.PepClientID || d.CatalogGeneration != c.Generation || d.CatalogDigest != c.CatalogDigest || d.CapabilityID != cap.CapabilityID || d.CapabilityVersion != cap.Version || d.ContractDigest != cap.ContractDigest || d.Method != cap.Method || d.CanonicalPath != r.URL.EscapedPath() || d.CanonicalQueryDigest != queryDigest || d.ForwardedHeaderDigest != headerDigest || d.BodyDigest != bodyDigest || d.BodyLength != body.length() || d.ProviderCredentialDigest != credentialDigest || d.ProviderSubject == "" || d.ProviderAudience == "" || d.RequestBinding != requestBinding {
		return decisionError{502, "dependency_unavailable"}
	}
	issued, issuedErr := time.Parse(time.RFC3339, d.IssuedAt)
	expiry, expiryErr := time.Parse(time.RFC3339, d.ExpiresAt)
	now := time.Now().UTC()
	if issuedErr != nil || expiryErr != nil || issued.After(now) || now.After(expiry) || !expiry.After(issued) || expiry.Sub(issued) > 5*time.Second {
		return decisionError{502, "dependency_unavailable"}
	}
	if actorOut != nil {
		*actorOut = d.ProviderSubject
	}
	if orgOut != nil {
		*orgOut = org
	}
	if !d.Allowed {
		return decisionError{403, "forbidden"}
	}
	if proof != nil {
		if proof.principalDigest != "" && proof.principalDigest != d.PrincipalDigest {
			return decisionError{502, "dependency_unavailable"}
		}
		proof.principalDigest = d.PrincipalDigest
	}
	if responseDigest != "" {
		if d.RecordScope != nil {
			return decisionError{502, "dependency_unavailable"}
		}
		*authorizedUntil = expiry
		return nil
	}
	if cap.RecordScope != nil && d.RecordScope != nil {
		if p.backend != nil && listState != nil && (d.RecordScope.Overflow || proof != nil) {
			if snap, snapErr := p.backend.ResolveRecordScope(ctx, auth, org, p.cfg.ProviderID, cap.CapabilityID, cap.Version); snapErr == nil && snap != nil {
				listState.snapshot = snap
			}
		}
		if d.RecordScope.Overflow {
			if cap.RecordScope.ResponseEnvelope == nil {
				return decisionError{502, "dependency_unavailable"}
			}
			if listState != nil {
				listState.overflow = true
			}
			*authorizedUntil = expiry
			return nil
		}
		if !d.RecordScope.ContainerAllowed && len(d.RecordScope.IDs) == 0 && cap.RecordScope.ResponseEnvelope != nil && listState != nil {
			listState.emptyShortCircuit = true
			*authorizedUntil = expiry
			return nil
		}
	}
	transformed, err := applyRecordScopeWithOrg(r.URL.RawQuery, cap.RecordScope, d.RecordScope, org)
	if err != nil {
		return decisionError{502, "dependency_unavailable"}
	}
	*upstreamQuery = transformed
	*authorizedUntil = expiry
	return nil
}

type authorizationExpiryKey struct{}

type responseMeta struct {
	resourceID   string
	resourceType string
	resourceMime string
}

func singleHeaderValue(h http.Header, key string) string {
	vs := h.Values(key)
	if len(vs) != 1 {
		return ""
	}
	return vs[0]
}

func extractResponseMeta(h http.Header) responseMeta {
	if len(h) == 0 {
		return responseMeta{}
	}
	return responseMeta{
		resourceID:   sink.SanitizeToken(singleHeaderValue(h, "X-Exposure-Resource-ID")),
		resourceType: sink.SanitizeToken(singleHeaderValue(h, "X-Exposure-Resource-Type")),
		resourceMime: sink.SanitizeMediaType(singleHeaderValue(h, "X-Exposure-Resource-Mime")),
	}
}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, cap capability, query string, headers http.Header, body *preparedBody, checks ...func([]byte, http.Header, int) ([]byte, error)) (int, string, bool, responseMeta) {
	u := *p.origin
	u.Path = r.URL.Path
	u.RawPath = r.URL.RawPath
	u.RawQuery = query
	u.ForceQuery = r.URL.ForceQuery
	req, err := http.NewRequestWithContext(r.Context(), cap.Method, u.String(), body.reader())
	if err != nil {
		errorJSON(w, 502, "dependency_unavailable")
		return 502, "dependency_unavailable", false, responseMeta{}
	}
	req.Header = headers.Clone()
	req.ContentLength = body.length()
	if cap.AccessMode == "authorized" {
		if p.cfg.AuthorizationMode == "service-token" {
			req.Header.Set("Authorization", p.cfg.UpstreamToken)
		} else {
			req.Header.Set("Authorization", r.Header.Get("Authorization"))
		}
	}
	req.Header.Set("X-Correlation-ID", randomBinding())
	if p.backend != nil && !p.backend.IsFresh() {
		errorJSON(w, http.StatusServiceUnavailable, "not_ready")
		return http.StatusServiceUnavailable, "not_ready", false, responseMeta{}
	}
	if expiry, ok := r.Context().Value(authorizationExpiryKey{}).(time.Time); ok && !expiry.After(time.Now()) {
		errorJSON(w, 502, "dependency_unavailable")
		return 502, "dependency_unavailable", false, responseMeta{}
	}
	resp, err := p.http.Do(req)
	if err != nil {
		if cap.Method != http.MethodGet && cap.Method != http.MethodHead && cap.Method != http.MethodOptions {
			// net/http cannot reliably tell a caller whether a buffered write made
			// it past the socket.  For mutations, preserve that ambiguity rather
			// than falsely claiming failure; Exposure never retries it.
			errorJSON(w, 502, "unknown_outcome")
			return 502, "unknown_outcome", false, responseMeta{}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			errorJSON(w, 504, "dependency_timeout")
			return 504, "dependency_timeout", false, responseMeta{}
		}
		errorJSON(w, 502, "dependency_unavailable")
		return 502, "dependency_unavailable", false, responseMeta{}
	}
	defer resp.Body.Close()
	allowedStatus := resp.StatusCode >= 200 && resp.StatusCode < 300
	for _, status := range cap.Response.ErrorStatuses {
		allowedStatus = allowedStatus || resp.StatusCode == status
	}
	if !allowedStatus {
		errorJSON(w, http.StatusBadGateway, "upstream_rejected")
		return http.StatusBadGateway, "upstream_rejected", false, responseMeta{}
	}
	if connectionNominatedAny(resp.Header) {
		errorJSON(w, http.StatusBadGateway, "dependency_unavailable")
		return http.StatusBadGateway, "dependency_unavailable", false, responseMeta{}
	}
	limit := int64(cap.Response.MaxBytes)
	if p.cfg.MaxResponseBytes < limit {
		limit = p.cfg.MaxResponseBytes
	}
	if limit <= 0 {
		errorJSON(w, 502, "dependency_unavailable")
		return 502, "dependency_unavailable", false, responseMeta{}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		errorJSON(w, 502, "dependency_unavailable")
		return 502, "dependency_unavailable", false, responseMeta{}
	}
	if value := resp.Header.Get("Content-Length"); value != "" {
		n, parseErr := strconv.ParseUint(value, 10, 63)
		if parseErr != nil || strings.Trim(value, "0123456789") != "" || (cap.Method != http.MethodHead && resp.StatusCode != http.StatusNotModified && n != uint64(len(b))) {
			errorJSON(w, 502, "dependency_unavailable")
			return 502, "dependency_unavailable", false, responseMeta{}
		}
	}
	for _, check := range checks {
		var err error
		b, err = check(b, resp.Header, resp.StatusCode)
		if err != nil {
			status, code := p.writeDecisionError(w, err)
			return status, code, status == http.StatusUnauthorized || status == http.StatusForbidden, responseMeta{}
		}
	}
	if p.backend != nil && !p.backend.IsFresh() {
		errorJSON(w, http.StatusServiceUnavailable, "not_ready")
		return http.StatusServiceUnavailable, "not_ready", false, responseMeta{}
	}
	var meta responseMeta
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		meta = extractResponseMeta(resp.Header)
	}
	allowed := map[string]bool{}
	for _, n := range cap.Response.ForwardHeaders {
		allowed[http.CanonicalHeaderKey(n)] = true
	}
	for n, vs := range resp.Header {
		cn := http.CanonicalHeaderKey(n)
		lower := strings.ToLower(cn)
		if !allowed[cn] || (cn != "Content-Length" && forbiddenHeader(cn)) || strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-exposure-resource-") {
			continue
		}
		if cn == "Content-Length" && len(checks) > 0 {
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			continue
		}
		if cn == "Etag" && len(checks) > 0 {
			continue
		}
		for _, v := range vs {
			w.Header().Add(cn, v)
		}
	}
	if cap.AccessMode == "authorized" || cap.AccessMode == "public_authn" {
		// Protected responses must not outlive their decision; login responses
		// can contain newly issued credentials even when upstream says cacheable.
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(b)
	return resp.StatusCode, "", false, meta
}

type decisionError struct {
	status int
	code   string
}

func (p *Proxy) wwwAuthenticateHeader() string {
	if p != nil && p.wwwAuthenticate != "" {
		return p.wwwAuthenticate
	}
	return "Bearer"
}

func (p *Proxy) errorJSON(w http.ResponseWriter, status int, code string) {
	errorJSONWithWWWAuthenticate(w, status, code, p.wwwAuthenticateHeader())
}

func (e decisionError) Error() string { return e.code }
func (p *Proxy) writeDecisionError(w http.ResponseWriter, e error) (int, string) {
	var d decisionError
	if errors.As(e, &d) {
		p.errorJSON(w, d.status, d.code)
		return d.status, d.code
	}
	p.errorJSON(w, 502, "dependency_unavailable")
	return 502, "dependency_unavailable"
}

func (p *Proxy) emitHTTPEvent(evSink *sink.Sink, r *http.Request, cap *capability, captures map[string]string, resourceID, verifiedOrg, actor string, statusCode int, errorCode string, authzDenied bool, start time.Time, metas ...responseMeta) {
	if evSink == nil {
		return
	}
	if !evSink.ShouldEmitHTTP(r.Method, authzDenied) {
		return
	}
	var meta responseMeta
	if len(metas) > 0 {
		meta = metas[0]
	}
	eventType := "exposure.request.completed"
	phase := "attempted"
	outcome := "failed"
	if authzDenied {
		eventType = "exposure.authz.denied"
		phase = "rejected"
		outcome = "denied"
	} else if (statusCode >= 200 && statusCode < 300) || statusCode == http.StatusNotModified {
		phase = "committed"
		outcome = "committed"
	}
	action := ""
	var sourceRef *sink.SourceRef
	capID := ""
	pathTemplate := ""
	if cap != nil {
		capID = cap.CapabilityID
		pathTemplate = cap.PathTemplate
		if cap.ActionID != nil {
			action = *cap.ActionID
		}
		resType := ""
		if cap.Resource != nil {
			resType = cap.Resource.Type
		}
		sourceRef = &sink.SourceRef{
			Provider:     p.cfg.ProviderID,
			ResourceType: resType,
			ResourceID:   resourceID,
		}
	}
	if meta.resourceID != "" || meta.resourceType != "" {
		if sourceRef == nil {
			sourceRef = &sink.SourceRef{Provider: p.cfg.ProviderID}
		}
		if meta.resourceID != "" {
			sourceRef.ResourceID = meta.resourceID
		}
		if meta.resourceType != "" {
			sourceRef.ResourceType = meta.resourceType
		}
	}
	attemptID := sink.SanitizeToken(r.Header.Get("X-Attempt-ID"))
	causationEventID := sink.SanitizeToken(r.Header.Get("X-Causation-Event-ID"))
	causation := &sink.Causation{
		Source:           "http",
		AttemptID:        attemptID,
		CausationEventID: causationEventID,
	}
	evSink.Emit(sink.Event{
		EventType:   eventType,
		Phase:       phase,
		Outcome:     outcome,
		OrgID:       verifiedOrg,
		WorkspaceID: extractWorkspaceID(captures),
		Actor:       actor,
		Action:      action,
		OperationID: attemptID,
		Causation:   causation,
		SourceRef:   sourceRef,
		Summary: sink.Summary{
			Protocol:     "http",
			Method:       r.Method,
			PathTemplate: pathTemplate,
			CapabilityID: capID,
			StatusCode:   statusCode,
			LatencyMS:    time.Since(start).Milliseconds(),
			ErrorCode:    errorCode,
			ResourceMime: meta.resourceMime,
		},
	})
}

func extractWorkspaceID(captures map[string]string) string {
	for _, k := range []string{"workspaceId", "workspace_id", "workspace"} {
		if v := sink.SanitizeToken(captures[k]); v != "" {
			return v
		}
	}
	return ""
}
func errorJSON(w http.ResponseWriter, status int, code string) {
	errorJSONWithWWWAuthenticate(w, status, code, "Bearer")
}

func errorJSONWithWWWAuthenticate(w http.ResponseWriter, status int, code, wwwAuthenticate string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if status == 401 {
		if wwwAuthenticate == "" {
			wwwAuthenticate = "Bearer"
		}
		w.Header().Set("WWW-Authenticate", wwwAuthenticate)
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"schemaVersion":1,"errorCode":"` + code + `"}`))
}
func strictJSON(b []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

// rejectDuplicateJSONKeys rejects duplicate member names at every object
// depth. encoding/json otherwise keeps the final occurrence, which could
// make the authorization extractor and upstream consumer disagree.
func rejectDuplicateJSONKeys(b []byte) error {
	if err, handled := rejectDuplicateJSONKeysFast(b); handled {
		return err
	}
	return rejectDuplicateJSONKeysDecoder(b)
}

func rejectDuplicateJSONKeysFast(b []byte) (error, bool) {
	i := skipJSONWS(b, 0)
	next, err, handled := scanJSONValueFast(b, i, 0)
	if !handled {
		return nil, false
	}
	if err != nil {
		return err, true
	}
	next = skipJSONWS(b, next)
	if next != len(b) {
		return errors.New("trailing JSON"), true
	}
	return nil, true
}

func scanJSONValueFast(b []byte, i, depth int) (int, error, bool) {
	if depth > 256 || i >= len(b) {
		return i, nil, false
	}
	switch b[i] {
	case '{':
		i = skipJSONWS(b, i+1)
		if i >= len(b) {
			return i, nil, false
		}
		if b[i] == '}' {
			return i + 1, nil, true
		}
		var keys [16][2]int
		nKeys := 0
		for {
			if i >= len(b) || b[i] != '"' {
				return i, nil, false
			}
			ks, ke, next, ok := scanUnescapedJSONString(b, i)
			if !ok {
				return i, nil, false
			}
			keyBytes := b[ks:ke]
			for j := 0; j < nKeys; j++ {
				if bytes.Equal(b[keys[j][0]:keys[j][1]], keyBytes) {
					return next, errors.New("duplicate JSON key"), true
				}
			}
			if nKeys >= len(keys) {
				return i, nil, false
			}
			keys[nKeys] = [2]int{ks, ke}
			nKeys++
			i = skipJSONWS(b, next)
			if i >= len(b) || b[i] != ':' {
				return i, nil, false
			}
			i = skipJSONWS(b, i+1)
			var err error
			var handled bool
			i, err, handled = scanJSONValueFast(b, i, depth+1)
			if !handled || err != nil {
				return i, err, handled
			}
			i = skipJSONWS(b, i)
			if i >= len(b) {
				return i, nil, false
			}
			if b[i] == '}' {
				return i + 1, nil, true
			}
			if b[i] != ',' {
				return i, nil, false
			}
			i = skipJSONWS(b, i+1)
		}
	case '[':
		i = skipJSONWS(b, i+1)
		if i >= len(b) {
			return i, nil, false
		}
		if b[i] == ']' {
			return i + 1, nil, true
		}
		for {
			var err error
			var handled bool
			i, err, handled = scanJSONValueFast(b, i, depth+1)
			if !handled || err != nil {
				return i, err, handled
			}
			i = skipJSONWS(b, i)
			if i >= len(b) {
				return i, nil, false
			}
			if b[i] == ']' {
				return i + 1, nil, true
			}
			if b[i] != ',' {
				return i, nil, false
			}
			i = skipJSONWS(b, i+1)
		}
	case '"':
		_, _, next, ok := scanUnescapedJSONString(b, i)
		if !ok {
			return i, nil, false
		}
		return next, nil, true
	case 't':
		if i+4 <= len(b) && b[i+1] == 'r' && b[i+2] == 'u' && b[i+3] == 'e' {
			return i + 4, nil, true
		}
		return i, nil, false
	case 'f':
		if i+5 <= len(b) && b[i+1] == 'a' && b[i+2] == 'l' && b[i+3] == 's' && b[i+4] == 'e' {
			return i + 5, nil, true
		}
		return i, nil, false
	case 'n':
		if i+4 <= len(b) && b[i+1] == 'u' && b[i+2] == 'l' && b[i+3] == 'l' {
			return i + 4, nil, true
		}
		return i, nil, false
	default:
		if b[i] == '-' || (b[i] >= '0' && b[i] <= '9') {
			next, ok := scanSimpleJSONNumber(b, i)
			if !ok {
				return i, nil, false
			}
			return next, nil, true
		}
		return i, nil, false
	}
}

func scanUnescapedJSONString(b []byte, i int) (int, int, int, bool) {
	if i >= len(b) || b[i] != '"' {
		return 0, 0, i, false
	}
	start := i + 1
	for j := start; j < len(b); j++ {
		c := b[j]
		if c == '"' {
			return start, j, j + 1, true
		}
		if c == '\\' || c < 0x20 || c >= 0x80 {
			return 0, 0, i, false
		}
	}
	return 0, 0, i, false
}

func scanSimpleJSONNumber(b []byte, i int) (int, bool) {
	if i < len(b) && b[i] == '-' {
		i++
	}
	if i >= len(b) {
		return i, false
	}
	if b[i] == '0' {
		i++
	} else if b[i] >= '1' && b[i] <= '9' {
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	} else {
		return i, false
	}
	if i < len(b) && b[i] == '.' {
		i++
		if i >= len(b) || b[i] < '0' || b[i] > '9' {
			return i, false
		}
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	if i < len(b) && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < len(b) && (b[i] == '+' || b[i] == '-') {
			i++
		}
		if i >= len(b) || b[i] < '0' || b[i] > '9' {
			return i, false
		}
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	return i, true
}

func rejectDuplicateJSONKeysDecoder(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := scanJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON")
		}
		return err
	}
	return nil
}

func scanJSONValue(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]struct{}{}
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object key")
			}
			if _, exists := seen[key]; exists {
				return errors.New("duplicate JSON key")
			}
			seen[key] = struct{}{}
			if err := scanJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("object terminator")
		}
	case '[':
		for dec.More() {
			if err := scanJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("array terminator")
		}
	default:
		return errors.New("invalid JSON delimiter")
	}
	return nil
}
func canonicalHeaders(h http.Header) string {
	names := make([]string, 0, len(h))
	for n := range h {
		names = append(names, strings.ToLower(n))
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n)
		b.WriteByte(':')
		b.WriteString(h.Get(n))
		b.WriteByte('\n')
	}
	return b.String()
}
func shaText(v string) string {
	var stack [512]byte
	if len(v) <= len(stack) {
		n := copy(stack[:], v)
		return shaBytes(stack[:n])
	}
	return shaBytes([]byte(v))
}
func shaBytes(v []byte) string {
	s := sha256.Sum256(v)
	var out [71]byte
	copy(out[:7], "sha256:")
	hex.Encode(out[7:], s[:])
	return string(out[:])
}
func credentialDigest(v string) string {
	const domainLen = len(credentialDomain)
	var stack [512]byte
	if domainLen+8+len(v) <= len(stack) {
		copy(stack[:domainLen], credentialDomain)
		binary.BigEndian.PutUint64(stack[domainLen:domainLen+8], uint64(len(v)))
		copy(stack[domainLen+8:], v)
		return shaBytes(stack[:domainLen+8+len(v)])
	}
	h := sha256.New()
	_, _ = h.Write([]byte(credentialDomain))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(v)))
	_, _ = h.Write(n[:])
	_, _ = h.Write([]byte(v))
	var sum [sha256.Size]byte
	var out [71]byte
	copy(out[:7], "sha256:")
	hex.Encode(out[7:], h.Sum(sum[:0]))
	return string(out[:])
}
func randomBinding() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func (l *authnLimiter) allow(remote, capabilityID string, now time.Time) (int, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil || net.ParseIP(host) == nil {
		return 1, false
	}
	mac := hmac.New(sha256.New, l.key)
	_, _ = mac.Write([]byte(host))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(capabilityID))
	peer := hex.EncodeToString(mac.Sum(nil)[:8])
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastPrune) >= time.Minute || (len(l.peers) >= maxAuthnPeers && now.Sub(l.lastPrune) >= time.Second) {
		l.pruneStale(now)
		l.lastPrune = now
	}
	l.global = refill(l.global, l.globalCapacity, l.globalRefill, now)
	bucket, knownPeer := l.peers[peer]
	if !knownPeer && len(l.peers) >= maxAuthnPeers {
		l.evictOldest()
	}
	b := refill(bucket, l.peerCapacity, l.peerRefill, now)
	if l.global.tokens < 1 || b.tokens < 1 {
		l.peers[peer] = b
		return retryAfter(l.global, b, l.globalRefill, l.peerRefill), false
	}
	l.global.tokens--
	b.tokens--
	l.peers[peer] = b
	return 0, true
}

func (l *authnLimiter) pruneStale(now time.Time) {
	for key, bucket := range l.peers {
		if now.Sub(bucket.updated) > authnPeerTTL {
			delete(l.peers, key)
		}
	}
}

func (l *authnLimiter) evictOldest() {
	var oldestKey string
	var oldest time.Time
	for key, bucket := range l.peers {
		if oldestKey == "" || bucket.updated.Before(oldest) || (bucket.updated.Equal(oldest) && key < oldestKey) {
			oldestKey, oldest = key, bucket.updated
		}
	}
	if oldestKey != "" {
		delete(l.peers, oldestKey)
	}
}
func refill(b tokenBucket, capacity float64, interval time.Duration, now time.Time) tokenBucket {
	if b.updated.IsZero() {
		return tokenBucket{tokens: capacity, updated: now}
	}
	b.tokens = minFloat(capacity, b.tokens+now.Sub(b.updated).Seconds()/interval.Seconds())
	b.updated = now
	return b
}
func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
func retryAfter(global, peer tokenBucket, globalEvery, peerEvery time.Duration) int {
	wait := globalEvery
	if peer.tokens < global.tokens {
		wait = peerEvery
	}
	seconds := int(wait.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	if seconds > 3600 {
		seconds = 3600
	}
	return seconds
}
func rawQueryHasKey(raw, key string) bool {
	if raw == "" {
		return false
	}
	if strings.IndexAny(raw, "%+;") < 0 {
		start := 0
		for i := 0; i <= len(raw); i++ {
			if i == len(raw) || raw[i] == '&' {
				part := raw[start:i]
				if part != "" {
					if eq := strings.IndexByte(part, '='); eq >= 0 {
						part = part[:eq]
					}
					if part == key {
						return true
					}
				}
				start = i + 1
			}
		}
		return false
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return true
	}
	return q.Has(key)
}

func hasCredential(r *http.Request) bool {
	return len(r.Header["Authorization"]) > 0 || len(r.Header["Proxy-Authorization"]) > 0 || rawQueryHasKey(r.URL.RawQuery, "access_token") || len(r.Header["Cookie"]) > 0
}

// extractBearerAndOrg enforces the standard Bearer credential and optional
// organization header contract without parsing IdP-specific JWT claims.
// Grant validates the token and returns the authoritative identity bindings.
func extractBearerAndOrg(r *http.Request, allowOrgless bool) (string, string, error) {
	authVals := r.Header["Authorization"]
	if len(authVals) != 1 || len(r.Header["Proxy-Authorization"]) > 0 || len(r.Header["Cookie"]) > 0 || rawQueryHasKey(r.URL.RawQuery, "access_token") || connectionNominates(r.Header, "Authorization") {
		return "", "", errors.New("auth")
	}
	auth := authVals[0]
	if validateBearerValue(auth) != nil {
		return "", "", errors.New("auth")
	}
	orgVals := r.Header["X-Organization-Id"]
	if len(orgVals) == 0 {
		if !allowOrgless {
			return "", "", errors.New("org")
		}
		return auth, "", nil
	}
	if len(orgVals) != 1 || orgVals[0] == "" {
		return "", "", errors.New("org")
	}
	return auth, orgVals[0], nil
}
func connectionNominates(h http.Header, name string) bool {
	vals := h["Connection"]
	if len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		start := 0
		for i := 0; i <= len(v); i++ {
			if i == len(v) || v[i] == ',' {
				if strings.EqualFold(strings.TrimSpace(v[start:i]), name) {
					return true
				}
				start = i + 1
			}
		}
	}
	return false
}
