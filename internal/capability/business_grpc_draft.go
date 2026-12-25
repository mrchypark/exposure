package capability

// This draft is restricted to an explicitly configured loopback test listener.
import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/mrchypark/exposure/internal/contracts"
	"github.com/mrchypark/exposure/internal/sink"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type businessCredentialHint struct {
	Subject  string `json:"subject"`
	Audience string `json:"audience"`
}

type businessDecisionEvidence struct {
	WireVersion              int                    `json:"wireVersion"`
	ProviderID               string                 `json:"providerId"`
	PepClientID              string                 `json:"pepClientId"`
	PepPolicyRevision        int64                  `json:"pepPolicyRevision"`
	CatalogGeneration        uint64                 `json:"catalogGeneration"`
	CatalogDigest            string                 `json:"catalogDigest"`
	CapabilityID             string                 `json:"capabilityId"`
	CapabilityVersion        uint64                 `json:"capabilityVersion"`
	ContractDigest           string                 `json:"contractDigest"`
	FullMethod               string                 `json:"fullMethod"`
	DescriptorDigest         string                 `json:"descriptorDigest"`
	RPCKind                  string                 `json:"rpcKind"`
	ResourceType             string                 `json:"resourceType"`
	ResourceID               string                 `json:"resourceId"`
	MessageDigest            string                 `json:"messageDigest"`
	MessageLength            int                    `json:"messageLength"`
	ForwardedMetadataDigest  string                 `json:"forwardedMetadataDigest"`
	ProviderCredentialDigest string                  `json:"providerCredentialDigest"`
	ProviderCredential       *businessCredentialHint `json:"providerCredential,omitempty"`
	RequestBinding           string                  `json:"requestBinding"`
}

type businessDecisionReceipt struct {
	WireVersion              *int                    `json:"wireVersion"`
	ProviderID               *string                 `json:"providerId"`
	PepClientID              *string                 `json:"pepClientId"`
	PepPolicyRevision        *int64                  `json:"pepPolicyRevision"`
	CatalogGeneration        *uint64                 `json:"catalogGeneration"`
	CatalogDigest            *string                 `json:"catalogDigest"`
	CapabilityID             *string                 `json:"capabilityId"`
	CapabilityVersion        *uint64                 `json:"capabilityVersion"`
	ContractDigest           *string                 `json:"contractDigest"`
	FullMethod               *string                 `json:"fullMethod"`
	DescriptorDigest         *string                 `json:"descriptorDigest"`
	RPCKind                  *string                 `json:"rpcKind"`
	ResourceType             *string                 `json:"resourceType"`
	ResourceID               *string                 `json:"resourceId"`
	MessageDigest            *string                 `json:"messageDigest"`
	MessageLength            *int                    `json:"messageLength"`
	ForwardedMetadataDigest  *string                 `json:"forwardedMetadataDigest"`
	ProviderCredentialDigest *string                 `json:"providerCredentialDigest"`
	ProviderCredential       *businessCredentialHint `json:"providerCredential"`
	RequestBinding           *string                 `json:"requestBinding"`
	Allowed                  *bool                   `json:"allowed"`
	Reason                   *string                 `json:"reason"`
	ActionID                 *string                 `json:"actionId"`
	OrganizationID           *string                 `json:"organizationId"`
	PrincipalDigest          *string                 `json:"principalDigest"`
	IssuedAt                 *string                 `json:"issuedAt"`
	ExpiresAt                *string                 `json:"expiresAt"`
}

type cachedBusinessCatalog struct {
	catalog        *businessCatalog
	byMethod       map[string]businessCapability
	evidencePrefix map[string][]byte
	expiresAt      time.Time
}

const maxPooledRPCBuf = 64 << 10

var rpcBufPool = sync.Pool{
	New: func() any { b := make([]byte, 0, 4096); return &b },
}

func getRPCBuf() *[]byte {
	p := rpcBufPool.Get().(*[]byte)
	*p = (*p)[:0]
	return p
}

func putRPCBuf(p *[]byte) {
	if cap(*p) <= maxPooledRPCBuf {
		*p = (*p)[:0]
		rpcBufPool.Put(p)
	}
}

// businessDraft supports isolated tests only. Upstream authentication is not
// implemented and it must not be used across a production trust boundary.
type businessDraft struct {
	proxy       *Proxy
	upstream    *grpc.ClientConn
	descriptors map[string][]byte
	// Explicitly reviewed full-call resource assignments, not caller input.
	allowed      map[string]businessCapability
	catalogPin   string
	maxBytes     int
	sem          chan struct{}
	upstreamOpts []grpc.CallOption

	catMu     sync.RWMutex
	refreshMu sync.Mutex
	catEpoch  uint64
	cached    *cachedBusinessCatalog
}

// Only an isolated literal-loopback test upstream is supported. The draft
// owns its connection so callers cannot install retry or hedging policies.
func newBusinessDraft(p *Proxy, target string, desc map[string][]byte, allowed map[string]businessCapability, pin string, max int) (*businessDraft, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() || port == "" || max <= 0 || max > grpcPayloadLimit {
		return nil, errors.New("isolated loopback target required")
	}
	conn, err := grpc.NewClient("passthrough:///"+target, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithNoProxy(), grpc.WithDisableRetry(), grpc.WithDisableServiceConfig())
	if err != nil {
		return nil, err
	}
	opts := []grpc.CallOption{
		grpc.ForceCodec(rawRPCCodec{}),
		grpc.MaxCallRecvMsgSize(max),
		grpc.MaxCallSendMsgSize(max),
	}
	return &businessDraft{proxy: p, upstream: conn, descriptors: desc, allowed: allowed, catalogPin: pin, maxBytes: max, sem: make(chan struct{}, 32), upstreamOpts: opts}, nil
}

// A single constructor keeps size, concurrency and compression controls in
// place for every isolated draft server.
func (d *businessDraft) newServer() (*grpc.Server, error) {
	if d == nil || d.maxBytes <= 0 || d.sem == nil {
		return nil, errors.New("invalid draft")
	}
	return newRawGRPCServer(d.handler, d.maxBytes, d.maxBytes, 32), nil
}

func (d *businessDraft) loadCatalog(ctx context.Context, now time.Time) (*cachedBusinessCatalog, error) {
	d.catMu.RLock()
	cached := d.cached
	d.catMu.RUnlock()
	if cached != nil && cached.expiresAt.After(now) {
		return cached, nil
	}
	d.refreshMu.Lock()
	defer d.refreshMu.Unlock()
	d.catMu.RLock()
	cached = d.cached
	epoch := d.catEpoch
	d.catMu.RUnlock()
	if cached != nil && cached.expiresAt.After(time.Now().UTC()) {
		return cached, nil
	}
	var rawCatalog []byte
	var err error
	if d.proxy.backend != nil {
		rawCatalog, err = d.proxy.backend.GRPCCatalog(ctx, d.proxy.cfg.ProviderID)
	} else {
		rawCatalog, err = d.proxy.learner.grpcCatalog(ctx, d.proxy.cfg.ProviderID, d.proxy.cfg.AppAuthKey)
	}
	if err != nil {
		return nil, err
	}
	now = time.Now().UTC()
	cat, err := parseBusinessCatalog(rawCatalog, d.proxy.cfg.ProviderID, d.proxy.cfg.PepClientID, d.catalogPin, now)
	if err != nil {
		return nil, err
	}
	exp, err := time.Parse(time.RFC3339Nano, cat.ExpiresAt)
	if err != nil {
		return nil, err
	}
	byMethod := make(map[string]businessCapability, len(cat.Capabilities))
	evidencePrefix := make(map[string][]byte, len(cat.Capabilities))
	emptyHash := shaBytes(nil)
	appendJSONStr := func(dst []byte, s string) ([]byte, error) {
		b, err := json.Marshal(s)
		if err != nil {
			return nil, err
		}
		return append(dst, b...), nil
	}
	for _, cap := range cat.Capabilities {
		if cap.Enabled {
			byMethod[cap.FullMethod] = cap
			var pre []byte
			pre = append(pre, `{"wireVersion":1,"providerId":`...)
			if pre, err = appendJSONStr(pre, cat.ProviderID); err != nil {
				return nil, err
			}
			pre = append(pre, `,"pepClientId":`...)
			if pre, err = appendJSONStr(pre, cat.PepClientID); err != nil {
				return nil, err
			}
			pre = append(pre, `,"pepPolicyRevision":`...)
			pre = strconv.AppendInt(pre, cat.PepPolicyRevision, 10)
			pre = append(pre, `,"catalogGeneration":`...)
			pre = strconv.AppendUint(pre, cat.Generation, 10)
			pre = append(pre, `,"catalogDigest":`...)
			if pre, err = appendJSONStr(pre, cat.CatalogDigest); err != nil {
				return nil, err
			}
			pre = append(pre, `,"capabilityId":`...)
			if pre, err = appendJSONStr(pre, cap.CapabilityID); err != nil {
				return nil, err
			}
			pre = append(pre, `,"capabilityVersion":`...)
			pre = strconv.AppendUint(pre, cap.Version, 10)
			pre = append(pre, `,"contractDigest":`...)
			if pre, err = appendJSONStr(pre, cap.ContractDigest); err != nil {
				return nil, err
			}
			pre = append(pre, `,"fullMethod":`...)
			if pre, err = appendJSONStr(pre, cap.FullMethod); err != nil {
				return nil, err
			}
			pre = append(pre, `,"descriptorDigest":`...)
			if pre, err = appendJSONStr(pre, cap.DescriptorDigest); err != nil {
				return nil, err
			}
			pre = append(pre, `,"rpcKind":"unary","resourceType":`...)
			if pre, err = appendJSONStr(pre, cap.ResourceType); err != nil {
				return nil, err
			}
			pre = append(pre, `,"resourceId":`...)
			if pre, err = appendJSONStr(pre, cap.ResourceID); err != nil {
				return nil, err
			}
			pre = append(pre, `,"forwardedMetadataDigest":"`...)
			pre = append(pre, emptyHash...)
			pre = append(pre, `","messageDigest":"`...)
			evidencePrefix[cap.FullMethod] = pre
		}
	}
	next := &cachedBusinessCatalog{catalog: cat, byMethod: byMethod, evidencePrefix: evidencePrefix, expiresAt: exp}
	d.catMu.Lock()
	if d.catEpoch == epoch && (d.cached == nil || next.catalog.Generation >= d.cached.catalog.Generation) {
		d.cached = next
	} else if d.cached != nil {
		next = d.cached
	}
	d.catMu.Unlock()
	return next, nil
}

func (d *businessDraft) invalidateCatalog(expected *cachedBusinessCatalog) {
	d.catMu.Lock()
	if d.cached == expected {
		d.cached = nil
		d.catEpoch++
	}
	d.catMu.Unlock()
}

func (d *businessDraft) handler(_ any, stream grpc.ServerStream) (retErr error) {
	if d.proxy == nil || (d.proxy.learner == nil && d.proxy.backend == nil) || d.upstream == nil || d.maxBytes <= 0 || d.sem == nil {
		return status.Error(codes.Unavailable, "unavailable")
	}
	if d.proxy.backend != nil && !d.proxy.backend.IsFresh() {
		return status.Error(codes.Unavailable, "unavailable")
	}
	evSink := d.proxy.sink.Load()
	var (
		start       time.Time
		verifiedOrg string
		method      string
		selected    businessCapability
		matched     bool
		actor       string
	)
	method, _ = grpc.MethodFromServerStream(stream)
	if evSink != nil {
		start = time.Now()
		defer func() {
			d.emitGRPCEvent(evSink, verifiedOrg, method, selected, matched, actor, retErr, start)
		}()
	}
	// The native transport cancels both RecvMsg calls on deadline; do not
	// spawn a reader goroutine that could outlive the request.
	deadline, ok := stream.Context().Deadline()
	now := time.Now()
	maxDeadline := 5 * time.Second
	if d.proxy.learner != nil && d.proxy.learner.timeout > 0 {
		maxDeadline = d.proxy.learner.timeout
	}
	if !ok || !deadline.After(now) || deadline.Sub(now) > maxDeadline {
		return status.Error(codes.DeadlineExceeded, "bounded deadline required")
	}
	select {
	case d.sem <- struct{}{}:
		defer func() { <-d.sem }()
	default:
		return status.Error(codes.ResourceExhausted, "busy")
	}
	compression, ok := stream.Context().Value(compressionKey{}).(*compressionState)
	if !ok || compression.state.Load() != 1 {
		return status.Error(codes.InvalidArgument, "compression unsupported")
	}
	md, ok := metadata.FromIncomingContext(stream.Context())
	if !ok {
		return status.Error(codes.Unauthenticated, "unauthorized")
	}
	for k, values := range md {
		switch k {
		// grpc-go exposes the client's response-compression advertisement as
		// metadata. It is untrusted, ignored and never forwarded upstream.
		case ":authority", "content-type", "user-agent", "grpc-accept-encoding":
		case "authorization", "x-organization-id":
			if len(values) != 1 {
				return status.Error(codes.Unauthenticated, "unauthorized")
			}
		default:
			return status.Error(codes.InvalidArgument, "unsupported metadata")
		}
	}
	authVals := md["authorization"]
	orgVals := md["x-organization-id"]
	if len(authVals) != 1 || len(orgVals) != 1 {
		return status.Error(codes.Unauthenticated, "unauthorized")
	}
	var auth, org string
	var err error
	auth, org, err = extractBearerHeader(authVals[0], orgVals[0])
	if err != nil {
		return status.Error(codes.Unauthenticated, "unauthorized")
	}
	if method == "" {
		return status.Error(codes.InvalidArgument, "invalid method")
	}
	cached, err := d.loadCatalog(stream.Context(), now.UTC())
	if err != nil {
		return status.Error(codes.Unavailable, "unavailable")
	}
	var found bool
	selected, found = cached.byMethod[method]
	approved, present := d.allowed[method]
	if !found || !present || selected != approved || selected.MaxMessageBytes > uint64(d.maxBytes) {
		return status.Error(codes.PermissionDenied, "denied")
	}
	matched = true
	bodyPtr := getRPCBuf()
	returnBody := true
	defer func() {
		if returnBody {
			putRPCBuf(bodyPtr)
		}
	}()
	if err := stream.RecvMsg(bodyPtr); err != nil || uint64(len(*bodyPtr)) > selected.MaxMessageBytes || len(*bodyPtr) > d.maxBytes {
		return status.Error(codes.InvalidArgument, "invalid request")
	}
	var extra []byte
	if err := stream.RecvMsg(&extra); err != io.EOF {
		return status.Error(codes.InvalidArgument, "unary request required")
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return status.Error(codes.Unavailable, "unavailable")
	}
	var bindingBuf [32]byte
	base64.RawURLEncoding.Encode(bindingBuf[:], nonce[:])
	binding := string(bindingBuf[:])
	catalog := cached.catalog
	msgDigest := shaBytes(*bodyPtr)
	credDigest := credentialDigest(auth)
	evidence := businessDecisionEvidence{
		WireVersion:              1,
		ProviderID:               catalog.ProviderID,
		PepClientID:              catalog.PepClientID,
		PepPolicyRevision:        catalog.PepPolicyRevision,
		CatalogGeneration:        catalog.Generation,
		CatalogDigest:            catalog.CatalogDigest,
		CapabilityID:             selected.CapabilityID,
		CapabilityVersion:        selected.Version,
		ContractDigest:           selected.ContractDigest,
		FullMethod:               method,
		DescriptorDigest:         selected.DescriptorDigest,
		RPCKind:                  "unary",
		ResourceType:             selected.ResourceType,
		ResourceID:               selected.ResourceID,
		MessageDigest:            msgDigest,
		MessageLength:            len(*bodyPtr),
		ForwardedMetadataDigest:  shaBytes(nil),
		ProviderCredentialDigest: credDigest,
		RequestBinding:           binding,
	}
	wirePtr := getRPCBuf()
	defer putRPCBuf(wirePtr)
	wire := append(*wirePtr, cached.evidencePrefix[method]...)
	wire = append(wire, msgDigest...)
	wire = append(wire, `","messageLength":`...)
	wire = strconv.AppendInt(wire, int64(len(*bodyPtr)), 10)
	wire = append(wire, `,"providerCredentialDigest":"`...)
	wire = append(wire, credDigest...)
	wire = append(wire, `","requestBinding":"`...)
	wire = append(wire, binding...)
	wire = append(wire, `"}`...)
	*wirePtr = wire
	if len(wire) > grpcPayloadLimit {
		return status.Error(codes.Unavailable, "unavailable")
	}
	var decisionJSON []byte
	if d.proxy.backend != nil {
		decisionJSON, err = d.proxy.backend.DecideGRPC(stream.Context(), wire, auth, org)
	} else {
		decisionJSON, err = d.proxy.learner.decideGrpc(stream.Context(), wire, auth, org, d.proxy.cfg.AppAuthKey)
	}
	if err != nil {
		if status.Code(err) == codes.FailedPrecondition {
			d.invalidateCatalog(cached)
		}
		return mapLearnerGRPCError(err)
	}
	expiry, subject, ok := verifyBusinessReceiptTyped(decisionJSON, evidence, selected.ActionID, org, cached.expiresAt, time.Now().UTC())
	if subject != "" {
		actor = subject
		verifiedOrg = org
	}
	if !ok {
		d.invalidateCatalog(cached)
		return status.Error(codes.PermissionDenied, "denied")
	}
	upstreamCtx, stop := context.WithDeadline(metadata.NewOutgoingContext(stream.Context(), metadata.MD{}), expiry)
	defer stop()
	// The request was authorized as raw bytes. Never forward caller metadata or
	// learner credentials, and never retry an uncertain upstream invocation.
	// response is handed directly to stream.SendMsg (which grpc-go may flush
	// asynchronously), so it must not be returned to a pool on return.
	// Similarly, if Invoke returns an error, loopyWriter may still reference
	// *bodyPtr, so only recycle bodyPtr when Invoke succeeds.
	var response []byte
	returnBody = false
	if err := d.upstream.Invoke(upstreamCtx, method, bodyPtr, &response, d.upstreamOpts...); err != nil {
		return status.Error(codes.Unavailable, "upstream unavailable")
	}
	returnBody = true
	if len(response) > d.maxBytes {
		return status.Error(codes.ResourceExhausted, "response too large")
	}
	return stream.SendMsg(&response)
}

func (d *businessDraft) emitGRPCEvent(evSink *sink.Sink, verifiedOrg, method string, selected businessCapability, matched bool, actor string, err error, start time.Time) {
	if evSink == nil {
		return
	}
	code := status.Code(err)
	isDeny := code == codes.Unauthenticated || code == codes.PermissionDenied
	if !matched && !isDeny {
		return
	}
	if !evSink.ShouldEmitGRPC(isDeny) {
		return
	}
	eventType := "exposure.grpc.completed"
	phase := "attempted"
	outcome := "failed"
	if isDeny {
		eventType = "exposure.grpc.authz.denied"
		phase = "rejected"
		outcome = "denied"
	} else if code == codes.OK {
		phase = "committed"
		outcome = "committed"
	}
	action := ""
	capID := ""
	var sourceRef *sink.SourceRef
	if matched {
		action = selected.ActionID
		capID = selected.CapabilityID
		sourceRef = &sink.SourceRef{
			Provider:     d.proxy.cfg.ProviderID,
			ResourceType: selected.ResourceType,
			ResourceID:   selected.ResourceID,
		}
	}
	evSink.Emit(sink.Event{
		EventType: eventType,
		Phase:     phase,
		Outcome:   outcome,
		OrgID:     verifiedOrg,
		Actor:     actor,
		Action:    action,
		Causation: &sink.Causation{Source: "grpc"},
		SourceRef: sourceRef,
		Summary: sink.Summary{
			Protocol:     "grpc",
			FullMethod:   method,
			CapabilityID: capID,
			GRPCCode:     code.String(),
			LatencyMS:    time.Since(start).Milliseconds(),
		},
	})
}

var businessReceiptKeys = []string{
	"wireVersion", "providerId", "pepClientId", "pepPolicyRevision",
	"catalogGeneration", "catalogDigest", "capabilityId", "capabilityVersion",
	"contractDigest", "fullMethod", "descriptorDigest", "rpcKind",
	"resourceType", "resourceId", "messageDigest", "messageLength",
	"forwardedMetadataDigest", "providerCredentialDigest", "providerCredential",
	"requestBinding", "allowed", "reason", "actionId", "organizationId",
	"principalDigest", "issuedAt", "expiresAt",
}

func verifyBusinessReceiptTyped(raw []byte, ev businessDecisionEvidence, action, org string, catalogExpiry, now time.Time) (time.Time, string, bool) {
	if len(raw) == 0 {
		return time.Time{}, "", false
	}
	if expiry, subject, ok, handled := verifyBusinessReceiptFast(raw, ev, action, org, catalogExpiry, now); handled {
		return expiry, subject, ok
	}
	if rejectDuplicateJSONKeys(raw) != nil {
		return time.Time{}, "", false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || !exactKeys(fields, businessReceiptKeys...) {
		return time.Time{}, "", false
	}
	var credFields map[string]json.RawMessage
	if json.Unmarshal(fields["providerCredential"], &credFields) != nil || !exactKeys(credFields, "subject", "audience") {
		return time.Time{}, "", false
	}
	var r businessDecisionReceipt
	if strictJSON(raw, &r) != nil {
		return time.Time{}, "", false
	}
	if r.WireVersion == nil || r.ProviderID == nil || r.PepClientID == nil || r.PepPolicyRevision == nil ||
		r.CatalogGeneration == nil || r.CatalogDigest == nil || r.CapabilityID == nil || r.CapabilityVersion == nil ||
		r.ContractDigest == nil || r.FullMethod == nil || r.DescriptorDigest == nil || r.RPCKind == nil ||
		r.ResourceType == nil || r.ResourceID == nil || r.MessageDigest == nil || r.MessageLength == nil ||
		r.ForwardedMetadataDigest == nil || r.ProviderCredentialDigest == nil || r.ProviderCredential == nil ||
		r.RequestBinding == nil || r.Allowed == nil || r.Reason == nil || r.ActionID == nil ||
		r.OrganizationID == nil || r.PrincipalDigest == nil || r.IssuedAt == nil || r.ExpiresAt == nil {
		return time.Time{}, "", false
	}
	if *r.WireVersion != ev.WireVersion || *r.ProviderID != ev.ProviderID || *r.PepClientID != ev.PepClientID ||
		*r.PepPolicyRevision != ev.PepPolicyRevision || *r.CatalogGeneration != ev.CatalogGeneration ||
		*r.CatalogDigest != ev.CatalogDigest || *r.CapabilityID != ev.CapabilityID || *r.CapabilityVersion != ev.CapabilityVersion ||
		*r.ContractDigest != ev.ContractDigest || *r.FullMethod != ev.FullMethod || *r.DescriptorDigest != ev.DescriptorDigest ||
		*r.RPCKind != ev.RPCKind || *r.ResourceType != ev.ResourceType || *r.ResourceID != ev.ResourceID ||
		*r.MessageDigest != ev.MessageDigest || *r.MessageLength != ev.MessageLength ||
		*r.ForwardedMetadataDigest != ev.ForwardedMetadataDigest || *r.ProviderCredentialDigest != ev.ProviderCredentialDigest ||
		r.ProviderCredential.Subject == "" || r.ProviderCredential.Audience == "" || *r.RequestBinding != ev.RequestBinding {
		return time.Time{}, "", false
	}
	if *r.Reason == "" || *r.ActionID != action || *r.OrganizationID != org || !contracts.IsPrincipalDigest(*r.PrincipalDigest) {
		return time.Time{}, "", false
	}
	issued, e1 := time.Parse(time.RFC3339Nano, *r.IssuedAt)
	expiry, e2 := time.Parse(time.RFC3339Nano, *r.ExpiresAt)
	if e1 != nil || e2 != nil || issued.After(now) || !expiry.After(now) || !expiry.After(issued) || expiry.Sub(issued) > 5*time.Second || expiry.After(catalogExpiry) {
		return time.Time{}, "", false
	}
	if !*r.Allowed {
		return time.Time{}, r.ProviderCredential.Subject, false
	}
	return expiry, r.ProviderCredential.Subject, true
}

func verifyBusinessReceiptFast(b []byte, ev businessDecisionEvidence, action, org string, catalogExpiry, now time.Time) (time.Time, string, bool, bool) {
	i := skipJSONWS(b, 0)
	if i >= len(b) || b[i] != '{' {
		return time.Time{}, "", false, false
	}
	i = skipJSONWS(b, i+1)
	const allSeen uint32 = (1 << 27) - 1
	var seen uint32
	var allowed bool
	var subjectBytes, reasonBytes, issuedBytes, expiryBytes []byte

	mark := func(bit uint32) bool {
		if seen&bit != 0 {
			return false
		}
		seen |= bit
		return true
	}
	expectStr := func(want string, bit uint32) (ok bool, handled bool) {
		if !mark(bit) {
			return false, true
		}
		v, n, esc, sok := scanSimpleJSONBytes(b, i)
		if !sok {
			if esc {
				return false, false
			}
			return false, true
		}
		if string(v) != want {
			return false, true
		}
		i = n
		return true, true
	}
	expectUint := func(want uint64, bit uint32) bool {
		if !mark(bit) {
			return false
		}
		v, n, uok := scanJSONUint(b, i)
		if !uok || v != want {
			return false
		}
		i = n
		return true
	}

	for {
		if i >= len(b) || b[i] == '}' {
			return time.Time{}, "", false, true
		}
		key, next, esc, sok := scanSimpleJSONBytes(b, i)
		if !sok {
			if esc {
				return time.Time{}, "", false, false
			}
			return time.Time{}, "", false, true
		}
		i = skipJSONWS(b, next)
		if i >= len(b) || b[i] != ':' {
			return time.Time{}, "", false, true
		}
		i = skipJSONWS(b, i+1)
		switch string(key) {
		case "wireVersion":
			if !expectUint(uint64(ev.WireVersion), 1<<0) {
				return time.Time{}, "", false, true
			}
		case "providerId":
			if ok, h := expectStr(ev.ProviderID, 1<<1); !ok {
				return time.Time{}, "", false, h
			}
		case "pepClientId":
			if ok, h := expectStr(ev.PepClientID, 1<<2); !ok {
				return time.Time{}, "", false, h
			}
		case "pepPolicyRevision":
			if ev.PepPolicyRevision <= 0 || !expectUint(uint64(ev.PepPolicyRevision), 1<<3) {
				return time.Time{}, "", false, true
			}
		case "catalogGeneration":
			if !expectUint(ev.CatalogGeneration, 1<<4) {
				return time.Time{}, "", false, true
			}
		case "catalogDigest":
			if ok, h := expectStr(ev.CatalogDigest, 1<<5); !ok {
				return time.Time{}, "", false, h
			}
		case "capabilityId":
			if ok, h := expectStr(ev.CapabilityID, 1<<6); !ok {
				return time.Time{}, "", false, h
			}
		case "capabilityVersion":
			if !expectUint(ev.CapabilityVersion, 1<<7) {
				return time.Time{}, "", false, true
			}
		case "contractDigest":
			if ok, h := expectStr(ev.ContractDigest, 1<<8); !ok {
				return time.Time{}, "", false, h
			}
		case "fullMethod":
			if ok, h := expectStr(ev.FullMethod, 1<<9); !ok {
				return time.Time{}, "", false, h
			}
		case "descriptorDigest":
			if ok, h := expectStr(ev.DescriptorDigest, 1<<10); !ok {
				return time.Time{}, "", false, h
			}
		case "rpcKind":
			if ok, h := expectStr(ev.RPCKind, 1<<11); !ok {
				return time.Time{}, "", false, h
			}
		case "resourceType":
			if ok, h := expectStr(ev.ResourceType, 1<<12); !ok {
				return time.Time{}, "", false, h
			}
		case "resourceId":
			if ok, h := expectStr(ev.ResourceID, 1<<13); !ok {
				return time.Time{}, "", false, h
			}
		case "messageDigest":
			if ok, h := expectStr(ev.MessageDigest, 1<<14); !ok {
				return time.Time{}, "", false, h
			}
		case "messageLength":
			if ev.MessageLength < 0 || !expectUint(uint64(ev.MessageLength), 1<<15) {
				return time.Time{}, "", false, true
			}
		case "forwardedMetadataDigest":
			if ok, h := expectStr(ev.ForwardedMetadataDigest, 1<<16); !ok {
				return time.Time{}, "", false, h
			}
		case "providerCredentialDigest":
			if ok, h := expectStr(ev.ProviderCredentialDigest, 1<<17); !ok {
				return time.Time{}, "", false, h
			}
		case "providerCredential":
			if !mark(1<<18) || i >= len(b) || b[i] != '{' {
				return time.Time{}, "", false, true
			}
			i = skipJSONWS(b, i+1)
			var credSeen uint8
			for {
				ckey, cnext, cesc, csok := scanSimpleJSONBytes(b, i)
				if !csok {
					if cesc {
						return time.Time{}, "", false, false
					}
					return time.Time{}, "", false, true
				}
				i = skipJSONWS(b, cnext)
				if i >= len(b) || b[i] != ':' {
					return time.Time{}, "", false, true
				}
				i = skipJSONWS(b, i+1)
				switch string(ckey) {
				case "subject":
					if credSeen&1 != 0 {
						return time.Time{}, "", false, true
					}
					credSeen |= 1
					v, n, vesc, vsok := scanSimpleJSONBytes(b, i)
					if !vsok {
						if vesc {
							return time.Time{}, "", false, false
						}
						return time.Time{}, "", false, true
					}
					if len(v) == 0 {
						return time.Time{}, "", false, true
					}
					subjectBytes = v
					i = n
				case "audience":
					if credSeen&2 != 0 {
						return time.Time{}, "", false, true
					}
					credSeen |= 2
					v, n, vesc, vsok := scanSimpleJSONBytes(b, i)
					if !vsok {
						if vesc {
							return time.Time{}, "", false, false
						}
						return time.Time{}, "", false, true
					}
					if len(v) == 0 {
						return time.Time{}, "", false, true
					}
					i = n
				default:
					return time.Time{}, "", false, true
				}
				i = skipJSONWS(b, i)
				if i >= len(b) {
					return time.Time{}, "", false, true
				}
				if b[i] == '}' {
					i++
					break
				}
				if b[i] != ',' {
					return time.Time{}, "", false, true
				}
				i = skipJSONWS(b, i+1)
			}
			if credSeen != 3 {
				return time.Time{}, "", false, true
			}
		case "requestBinding":
			if ok, h := expectStr(ev.RequestBinding, 1<<19); !ok {
				return time.Time{}, "", false, h
			}
		case "allowed":
			if !mark(1 << 20) {
				return time.Time{}, "", false, true
			}
			bv, n, bok := scanJSONBool(b, i)
			if !bok {
				return time.Time{}, "", false, true
			}
			allowed = bv
			i = n
		case "reason":
			if !mark(1 << 21) {
				return time.Time{}, "", false, true
			}
			v, n, vesc, vsok := scanSimpleJSONBytes(b, i)
			if !vsok {
				if vesc {
					return time.Time{}, "", false, false
				}
				return time.Time{}, "", false, true
			}
			reasonBytes = v
			i = n
		case "actionId":
			if ok, h := expectStr(action, 1<<22); !ok {
				return time.Time{}, "", false, h
			}
		case "organizationId":
			if ok, h := expectStr(org, 1<<23); !ok {
				return time.Time{}, "", false, h
			}
		case "principalDigest":
			if !mark(1 << 24) {
				return time.Time{}, "", false, true
			}
			v, n, vesc, vsok := scanSimpleJSONBytes(b, i)
			if !vsok {
				if vesc {
					return time.Time{}, "", false, false
				}
				return time.Time{}, "", false, true
			}
			if !isLowerHexBytes(v, 64) {
				return time.Time{}, "", false, true
			}
			i = n
		case "issuedAt":
			if !mark(1 << 25) {
				return time.Time{}, "", false, true
			}
			v, n, vesc, vsok := scanSimpleJSONBytes(b, i)
			if !vsok {
				if vesc {
					return time.Time{}, "", false, false
				}
				return time.Time{}, "", false, true
			}
			issuedBytes = v
			i = n
		case "expiresAt":
			if !mark(1 << 26) {
				return time.Time{}, "", false, true
			}
			v, n, vesc, vsok := scanSimpleJSONBytes(b, i)
			if !vsok {
				if vesc {
					return time.Time{}, "", false, false
				}
				return time.Time{}, "", false, true
			}
			expiryBytes = v
			i = n
		default:
			return time.Time{}, "", false, true
		}
		i = skipJSONWS(b, i)
		if i >= len(b) {
			return time.Time{}, "", false, true
		}
		if b[i] == '}' {
			i = skipJSONWS(b, i+1)
			if i != len(b) || seen != allSeen || len(reasonBytes) == 0 {
				return time.Time{}, "", false, true
			}
			issued, e1 := parseRFC3339NanoBytes(issuedBytes)
			expiry, e2 := parseRFC3339NanoBytes(expiryBytes)
			if e1 != nil || e2 != nil || issued.After(now) || !expiry.After(now) || !expiry.After(issued) || expiry.Sub(issued) > 5*time.Second || expiry.After(catalogExpiry) {
				return time.Time{}, "", false, true
			}
			if !allowed {
				return time.Time{}, string(subjectBytes), false, true
			}
			return expiry, string(subjectBytes), true, true
		}
		if b[i] != ',' {
			return time.Time{}, "", false, true
		}
		i = skipJSONWS(b, i+1)
	}
}
