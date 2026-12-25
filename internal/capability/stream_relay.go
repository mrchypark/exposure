package capability

// This isolated pilot assumes every process sharing its network namespace is
// trusted. It must not be exposed to an untrusted network or another Pod.
import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/mrchypark/exposure/pkg/pdpbackend"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	streamRequestMax      = 4 << 10
	streamFrameWireMax    = (64 << 10) + 1024
	streamResponseWireMax = (256 << 10) + (16 << 10)
	streamMaxFrames       = 4096
)

// streamPilot is intentionally not connected to production startup. Selectors
// are accepted solely from a trusted colocated caller; they are not identity.
type streamPilot struct {
	proxy       *Proxy
	upstream    *grpc.ClientConn
	method      string
	provider    string
	org         string
	action      string
	resource    string
	resourceKey string
	selectors   []string
	fixed       map[string]string
	limit       int
	maxFrames   int
	sem         chan struct{}
	streamOpts  []grpc.CallOption
	checkPrefix []byte
	checkSuffix []byte
}

func newStreamPilot(p *Proxy, target, method string, descriptor []byte, digest, provider, org, action, resource, resourceKey string, selectors []string, fixed map[string]string, limit, maxFrames int) (*streamPilot, error) {
	hasPDP := p != nil && ((p.learner != nil && p.learner.timeout > 0 && p.cfg.AppAuthKey != "") || p.backend != nil)
	if !loopbackAddress(target, false) ||
		!hasPDP || provider == "" || provider != p.cfg.ProviderID ||
		org == "" || action == "" || resource == "" ||
		limit <= 0 || limit > streamResponseWireMax || maxFrames <= 0 || maxFrames > streamMaxFrames || len(selectors) == 0 || len(selectors) > 8 || len(fixed) == 0 {
		return nil, errors.New("invalid isolated stream configuration")
	}
	if shaBytes(descriptor) != digest || !serverStreamMethod(descriptor, method) {
		return nil, errors.New("invalid stream descriptor")
	}
	seen := make(map[string]bool)
	for _, key := range selectors {
		if key == "" || key != strings.ToLower(key) || seen[key] ||
			key == "authorization" || key == "x-organization-id" || key == "x-grant-app-auth-key" ||
			strings.HasPrefix(key, "grpc-") || !strings.HasPrefix(key, "x-") {
			return nil, errors.New("invalid selector key")
		}
		for _, c := range key {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return nil, errors.New("invalid selector key")
			}
		}
		seen[key] = true
	}
	if !seen[resourceKey] || fixed[resourceKey] != "" {
		return nil, errors.New("invalid resource selector")
	}
	fixedCopy := make(map[string]string, len(fixed))
	for key, value := range fixed {
		if !seen[key] || !streamSelectorValue(value) {
			return nil, errors.New("invalid fixed selector")
		}
		fixedCopy[key] = value
	}
	conn, err := grpc.NewClient("passthrough:///"+target, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithNoProxy(), grpc.WithDisableRetry(), grpc.WithDisableServiceConfig())
	if err != nil {
		return nil, err
	}
	opts := []grpc.CallOption{
		grpc.ForceCodec(rawRPCCodec{}),
		grpc.MaxCallRecvMsgSize(streamFrameWireMax),
		grpc.MaxCallSendMsgSize(streamRequestMax),
	}
	actionJSON, err := json.Marshal(action)
	if err != nil {
		return nil, err
	}
	providerJSON, err := json.Marshal(provider)
	if err != nil {
		return nil, err
	}
	resourceJSON, err := json.Marshal(resource)
	if err != nil {
		return nil, err
	}
	var pre []byte
	pre = append(pre, `{"checks":[{"action":`...)
	pre = append(pre, actionJSON...)
	pre = append(pre, `,"resource":{"id":`...)
	var suf []byte
	suf = append(suf, `,"provider":`...)
	suf = append(suf, providerJSON...)
	suf = append(suf, `,"type":`...)
	suf = append(suf, resourceJSON...)
	suf = append(suf, `}}]}`...)
	return &streamPilot{proxy: p, upstream: conn, method: method, provider: provider, org: org, action: action, resource: resource, resourceKey: resourceKey, selectors: append([]string(nil), selectors...), fixed: fixedCopy, limit: limit, maxFrames: maxFrames, sem: make(chan struct{}, 16), streamOpts: opts, checkPrefix: pre, checkSuffix: suf}, nil
}

func serverStreamMethod(raw []byte, method string) bool {
	return validateMethodDescriptor(raw, "", method, false, true) == nil
}

func streamSelectorValue(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (s *streamPilot) server() *grpc.Server {
	return newRawGRPCServer(s.handler, streamRequestMax, streamFrameWireMax, 16)
}

func (s *streamPilot) handler(_ any, stream grpc.ServerStream) error {
	if s.proxy == nil || (s.proxy.learner == nil && s.proxy.backend == nil) {
		return status.Error(codes.Unavailable, "unavailable")
	}
	if s.proxy.backend != nil && !s.proxy.backend.IsFresh() {
		return status.Error(codes.Unavailable, "unavailable")
	}
	deadline, ok := stream.Context().Deadline()
	now := time.Now()
	if !ok || !deadline.After(now) || deadline.Sub(now) > 3*time.Second {
		return status.Error(codes.DeadlineExceeded, "bounded deadline required")
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		return status.Error(codes.ResourceExhausted, "busy")
	}
	compression, ok := stream.Context().Value(compressionKey{}).(*compressionState)
	if !ok || compression.state.Load() != 1 {
		return status.Error(codes.InvalidArgument, "compression unsupported")
	}
	method, ok := grpc.MethodFromServerStream(stream)
	if !ok || method != s.method {
		return status.Error(codes.PermissionDenied, "denied")
	}
	md, ok := metadata.FromIncomingContext(stream.Context())
	if !ok || len(md["authorization"]) != 1 || len(md["x-organization-id"]) != 1 || md["x-organization-id"][0] != s.org {
		return status.Error(codes.Unauthenticated, "unauthorized")
	}
	for k, values := range md {
		switch k {
		case ":authority", "content-type", "user-agent", "grpc-accept-encoding":
		case "authorization", "x-organization-id":
			if len(values) != 1 {
				return status.Error(codes.Unauthenticated, "unauthorized")
			}
		default:
			allowed := false
			for _, key := range s.selectors {
				if k == key {
					allowed = true
					break
				}
			}
			if !allowed || len(values) != 1 || !streamSelectorValue(values[0]) {
				return status.Error(codes.InvalidArgument, "invalid metadata")
			}
		}
	}
	out := make(metadata.MD, len(s.selectors))
	for _, key := range s.selectors {
		values := md[key]
		if len(values) != 1 || !streamSelectorValue(values[0]) {
			return status.Error(codes.InvalidArgument, "missing selector")
		}
		if expected, fixed := s.fixed[key]; fixed && expected != values[0] {
			return status.Error(codes.PermissionDenied, "denied")
		}
		out[key] = values
	}
	auth, org, err := extractBearerHeader(md["authorization"][0], s.org)
	if err != nil || org != s.org {
		return status.Error(codes.Unauthenticated, "unauthorized")
	}
	var body, extra []byte
	if err := stream.RecvMsg(&body); err != nil || len(body) > streamRequestMax {
		return status.Error(codes.InvalidArgument, "invalid request")
	}
	if err := stream.RecvMsg(&extra); err != io.EOF {
		return status.Error(codes.InvalidArgument, "one request required")
	}
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	if err := s.check(ctx, auth, org, out[s.resourceKey][0]); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return status.Error(codes.Canceled, "canceled")
	}
	upstreamCtx := metadata.NewOutgoingContext(ctx, out)
	up, err := s.upstream.NewStream(upstreamCtx, &grpc.StreamDesc{ServerStreams: true}, s.method, s.streamOpts...)
	if err != nil {
		return status.Error(codes.Unavailable, "upstream unavailable")
	}
	if up.SendMsg(&body) != nil || up.CloseSend() != nil {
		return status.Error(codes.Unavailable, "upstream unavailable")
	}
	total, frames := 0, 0
	for {
		var frame []byte
		err := up.RecvMsg(&frame)
		if err == io.EOF {
			if frames == 0 {
				return status.Error(codes.Unavailable, "empty upstream response")
			}
			return nil
		}
		if err != nil {
			return status.Error(codes.Unavailable, "upstream unavailable")
		}
		frames++
		if frames > s.maxFrames || len(frame) > streamFrameWireMax || len(frame) > s.limit-total {
			return status.Error(codes.ResourceExhausted, "response too large")
		}
		total += len(frame)
		if err := ctx.Err(); err != nil {
			return status.Error(codes.Canceled, "canceled")
		}
		if err := stream.SendMsg(&frame); err != nil {
			return err
		}
	}
}

type streamCheckResource struct {
	ID       string `json:"id"`
	Provider string `json:"provider"`
	Type     string `json:"type"`
}

type streamCheckItem struct {
	Action   string              `json:"action"`
	Resource streamCheckResource `json:"resource"`
}

type streamCheckBatch struct {
	Checks []streamCheckItem `json:"checks"`
}

type streamCheckResultItem struct {
	Allowed *bool   `json:"allowed"`
	Reason  *string `json:"reason"`
}

type streamCheckResponse struct {
	Results           []streamCheckResultItem `json:"results"`
	PepPolicyRevision *int64                  `json:"pepPolicyRevision"`
}

func (s *streamPilot) check(ctx context.Context, auth, org, resourceID string) error {
	if direct, ok := s.proxy.backend.(pdpbackend.DirectBatchChecker); ok {
		one := [1]pdpbackend.UserCheck{{Action: s.action, ResourceType: s.resource, ResourceID: resourceID}}
		res, err := direct.BatchCheckUserDirect(ctx, s.provider, one[:], auth, org)
		if err != nil {
			switch status.Code(err) {
			case codes.Unauthenticated:
				return status.Error(codes.Unauthenticated, "unauthorized")
			case codes.PermissionDenied:
				return status.Error(codes.PermissionDenied, "denied")
			case codes.DeadlineExceeded:
				return status.Error(codes.DeadlineExceeded, "timeout")
			}
			return status.Error(codes.Unavailable, "authorization unavailable")
		}
		if len(res) != 1 {
			return status.Error(codes.Unavailable, "authorization unavailable")
		}
		if !res[0] {
			return status.Error(codes.PermissionDenied, "denied")
		}
		return nil
	}
	var stack [256]byte
	body := append(stack[:0], s.checkPrefix...)
	body = append(body, '"')
	body = append(body, resourceID...)
	body = append(body, '"')
	body = append(body, s.checkSuffix...)
	var (
		decisionJSON []byte
		err          error
	)
	if s.proxy.backend != nil {
		decisionJSON, err = s.proxy.backend.BatchCheckProviderUser(ctx, s.provider, body, auth, org)
	} else {
		decisionJSON, err = s.proxy.learner.batchCheckProviderUser(ctx, s.provider, body, auth, org, s.proxy.cfg.AppAuthKey)
	}
	if err != nil {
		return status.Error(codes.Unavailable, "authorization unavailable")
	}
	if allowed, hasReason, _, ok, handled := decodeStreamCheckFast(decisionJSON); handled {
		if !ok || !hasReason {
			return status.Error(codes.Unavailable, "authorization unavailable")
		}
		if !allowed {
			return status.Error(codes.PermissionDenied, "denied")
		}
		return nil
	}
	if rejectDuplicateJSONKeys(decisionJSON) != nil {
		return status.Error(codes.Unavailable, "authorization unavailable")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(decisionJSON, &fields) != nil || !exactKeys(fields, "results", "pepPolicyRevision") {
		return status.Error(codes.Unavailable, "authorization unavailable")
	}
	var checks []map[string]json.RawMessage
	if json.Unmarshal(fields["results"], &checks) != nil || len(checks) != 1 || !exactKeys(checks[0], "allowed", "reason") {
		return status.Error(codes.Unavailable, "authorization unavailable")
	}
	var result streamCheckResponse
	if strictJSON(decisionJSON, &result) != nil || len(result.Results) != 1 || result.PepPolicyRevision == nil || *result.PepPolicyRevision <= 0 || result.Results[0].Allowed == nil || result.Results[0].Reason == nil || *result.Results[0].Reason == "" {
		return status.Error(codes.Unavailable, "authorization unavailable")
	}
	if !*result.Results[0].Allowed {
		return status.Error(codes.PermissionDenied, "denied")
	}
	return nil
}
