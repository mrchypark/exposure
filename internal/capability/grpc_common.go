package capability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

const grpcShutdownGrace = 2 * time.Second

// rawRPCCodec preserves protobuf message bytes rather than re-marshalling.
type rawRPCCodec struct{}

func (rawRPCCodec) Name() string { return "proto" }
func (rawRPCCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.(*[]byte)
	if !ok {
		return nil, errors.New("raw message required")
	}
	return *b, nil
}
func (rawRPCCodec) Unmarshal(b []byte, v any) error {
	p, ok := v.(*[]byte)
	if !ok {
		return errors.New("raw message required")
	}
	*p = append((*p)[:0], b...)
	return nil
}

type compressionKey struct{}
type compressionState struct{ state atomic.Uint32 }
type rejectCompressedStats struct{}

func (rejectCompressedStats) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return context.WithValue(ctx, compressionKey{}, &compressionState{})
}
func (rejectCompressedStats) HandleRPC(ctx context.Context, event stats.RPCStats) {
	if header, ok := event.(*stats.InHeader); ok {
		if s, ok := ctx.Value(compressionKey{}).(*compressionState); ok {
			if header.Compression == "" || header.Compression == "identity" {
				s.state.Store(1)
			} else {
				s.state.Store(2)
			}
		}
	}
}
func (rejectCompressedStats) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}
func (rejectCompressedStats) HandleConn(context.Context, stats.ConnStats) {}

func newRawGRPCServer(handler grpc.StreamHandler, maxRecv, maxSend, maxConcurrent int) *grpc.Server {
	return grpc.NewServer(
		grpc.StatsHandler(rejectCompressedStats{}),
		grpc.ForceServerCodec(rawRPCCodec{}),
		grpc.UnknownServiceHandler(handler),
		grpc.MaxRecvMsgSize(maxRecv),
		grpc.MaxSendMsgSize(maxSend),
		grpc.MaxConcurrentStreams(uint32(maxConcurrent)),
	)
}

func stopGRPCServerBounded(s *grpc.Server, timeout time.Duration) {
	if s == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		s.GracefulStop()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		s.Stop()
		<-done
	}
}

func loopbackAddress(addr string, allowZero bool) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	n, e := strconv.Atoi(port)
	return ip != nil && ip.IsLoopback() && e == nil && n >= 0 && n <= 65535 && (allowZero || n > 0) && strconv.Itoa(n) == port
}

func readImmutableJSONFile(path string, maxBytes int) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("configuration must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("configuration changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil || len(b) == 0 || len(b) > maxBytes || !utf8.Valid(b) || rejectDuplicateJSONKeys(b) != nil {
		return nil, errors.New("invalid configuration file")
	}
	return b, nil
}

func bindReservedLoopback(listen string, reserved net.Listener, label string) (net.Listener, error) {
	if reserved != nil {
		if reserved.Addr().Network() != "tcp" || reserved.Addr().String() != listen {
			return nil, errors.New("reserved listener mismatch")
		}
		return reserved, nil
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("%s listener: %w", label, err)
	}
	return ln, nil
}

func exactKeys(fields map[string]json.RawMessage, keys ...string) bool {
	if len(fields) != len(keys) {
		return false
	}
	for _, key := range keys {
		v, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
	}
	return true
}

func validateMethodDescriptor(raw []byte, expectedDigest, fullMethod string, wantClientStream, wantServerStream bool) error {
	if len(raw) == 0 || (expectedDigest != "" && shaBytes(raw) != expectedDigest) {
		return errors.New("descriptor digest mismatch")
	}
	var set descriptorpb.FileDescriptorSet
	if err := proto.Unmarshal(raw, &set); err != nil {
		return err
	}
	files, err := protodesc.NewFiles(&set)
	if err != nil {
		return err
	}
	parts := strings.Split(strings.TrimPrefix(fullMethod, "/"), "/")
	if !strings.HasPrefix(fullMethod, "/") || len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return errors.New("invalid full method")
	}
	service, err := files.FindDescriptorByName(protoreflect.FullName(parts[0]))
	if err != nil {
		return err
	}
	svc, ok := service.(protoreflect.ServiceDescriptor)
	if !ok {
		return errors.New("not a service")
	}
	method := svc.Methods().ByName(protoreflect.Name(parts[1]))
	if method == nil || method.IsStreamingClient() != wantClientStream || method.IsStreamingServer() != wantServerStream {
		return errors.New("method streaming kind mismatch")
	}
	return nil
}

// validateBearerValue requires "Bearer <token>" where token is nonempty
// printable non-space ASCII (0x21..0x7e), rejecting HTAB and control bytes.
func validateBearerValue(raw string) error {
	if !strings.HasPrefix(raw, "Bearer ") {
		return errors.New("auth")
	}
	token := raw[len("Bearer "):]
	if len(token) == 0 {
		return errors.New("auth")
	}
	for i := 0; i < len(token); i++ {
		if token[i] <= 0x20 || token[i] >= 0x7f {
			return errors.New("auth")
		}
	}
	return nil
}

// extractBearerHeader validates a single standard Bearer authorization value
// and nonempty organization without parsing IdP-specific JWT claims.
func extractBearerHeader(rawAuth, org string) (string, string, error) {
	if validateBearerValue(rawAuth) != nil || org == "" {
		return "", "", errors.New("auth")
	}
	return rawAuth, org, nil
}

func mapLearnerGRPCError(err error) error {
	switch status.Code(err) {
	case codes.Unauthenticated:
		return status.Error(codes.Unauthenticated, "unauthorized")
	case codes.PermissionDenied:
		return status.Error(codes.PermissionDenied, "denied")
	case codes.InvalidArgument:
		return status.Error(codes.InvalidArgument, "invalid request")
	case codes.DeadlineExceeded:
		return status.Error(codes.DeadlineExceeded, "deadline exceeded")
	case codes.Canceled:
		return status.Error(codes.Canceled, "canceled")
	case codes.ResourceExhausted:
		return status.Error(codes.ResourceExhausted, "resource exhausted")
	default:
		return status.Error(codes.Unavailable, "unavailable")
	}
}

// skipJSONWS advances i past RFC 8259 JSON whitespace.
func skipJSONWS(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

// scanSimpleJSONString scans a JSON string starting at b[i] == '"'.
// If it contains no backslash escape, it returns the unescaped slice directly
// with hasEscape=false (zero allocation). Otherwise it sets hasEscape=true so
// callers can fall back to encoding/json for full escape handling.
func scanSimpleJSONString(b []byte, i int) (val string, next int, hasEscape bool, ok bool) {
	if i >= len(b) || b[i] != '"' {
		return "", 0, false, false
	}
	start := i + 1
	i = start
	for i < len(b) {
		c := b[i]
		if c == '"' {
			if !utf8.Valid(b[start:i]) {
				return "", 0, false, false
			}
			return string(b[start:i]), i + 1, false, true
		}
		if c == '\\' {
			return "", 0, true, false
		}
		if c < 0x20 {
			return "", 0, false, false
		}
		i++
	}
	return "", 0, false, false
}

// scanJSONUint scans a non-negative JSON integer (no leading zero except "0").
func scanJSONUint(b []byte, i int) (uint64, int, bool) {
	if i >= len(b) || b[i] < '0' || b[i] > '9' {
		return 0, 0, false
	}
	start := i
	if b[i] == '0' {
		i++
		if i < len(b) && b[i] >= '0' && b[i] <= '9' {
			return 0, 0, false
		}
	} else {
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	if i < len(b) && (b[i] == '.' || b[i] == 'e' || b[i] == 'E') {
		return 0, 0, false
	}
	v, err := strconv.ParseUint(string(b[start:i]), 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return v, i, true
}

func scanJSONBool(b []byte, i int) (bool, int, bool) {
	if i+4 <= len(b) && string(b[i:i+4]) == "true" {
		return true, i + 4, true
	}
	if i+5 <= len(b) && string(b[i:i+5]) == "false" {
		return false, i + 5, true
	}
	return false, 0, false
}

// skipJSONValueFast skips a JSON value assuming the caller already validated
// the document structure with strictJSON / encoding/json.
func skipJSONValueFast(b []byte, i int) (int, bool) {
	i = skipJSONWS(b, i)
	if i >= len(b) {
		return 0, false
	}
	switch b[i] {
	case '"':
		i++
		for i < len(b) {
			if b[i] == '\\' {
				i += 2
				continue
			}
			if b[i] == '"' {
				return i + 1, true
			}
			if b[i] < 0x20 {
				return 0, false
			}
			i++
		}
		return 0, false
	case '{', '[':
		open := b[i]
		closeCh := byte('}')
		if open == '[' {
			closeCh = ']'
		}
		depth := 1
		i++
		for i < len(b) && depth > 0 {
			switch b[i] {
			case '"':
				var ok bool
				i, ok = skipJSONValueFast(b, i)
				if !ok {
					return 0, false
				}
				continue
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 && b[i] != closeCh {
					return 0, false
				}
			}
			i++
		}
		return i, depth == 0
	default:
		for i < len(b) {
			switch b[i] {
			case ',', '}', ']', ' ', '\t', '\r', '\n':
				return i, true
			default:
				i++
			}
		}
		return i, true
	}
}

// hasCaseAliasedPolicyKey checks whether a top-level JSON object contains any
// case-insensitive spelling of "wireVersion" or "pepPolicyRevision" that does
// not match the exact casing. Returns fallback=true if a key has an escape.
func hasCaseAliasedPolicyKey(b []byte) (aliased bool, fallback bool) {
	i := skipJSONWS(b, 0)
	if i >= len(b) || b[i] != '{' {
		return false, true
	}
	i = skipJSONWS(b, i+1)
	if i < len(b) && b[i] == '}' {
		return false, false
	}
	for {
		key, next, esc, ok := scanSimpleJSONString(b, i)
		if !ok {
			return false, true
		}
		if esc {
			return false, true
		}
		if (strings.EqualFold(key, "wireVersion") && key != "wireVersion") ||
			(strings.EqualFold(key, "pepPolicyRevision") && key != "pepPolicyRevision") {
			return true, false
		}
		i = skipJSONWS(b, next)
		if i >= len(b) || b[i] != ':' {
			return false, true
		}
		i, ok = skipJSONValueFast(b, i+1)
		if !ok {
			return false, true
		}
		i = skipJSONWS(b, i)
		if i >= len(b) {
			return false, true
		}
		if b[i] == '}' {
			return false, false
		}
		if b[i] != ',' {
			return false, true
		}
		i = skipJSONWS(b, i+1)
	}
}

// decodeStreamCheckFast parses {"results":[{"allowed":bool,"reason":str}],"pepPolicyRevision":int}
// in a single zero-map pass. Returns handled=false if escaped strings are encountered.
func decodeStreamCheckFast(b []byte) (allowed bool, reason string, rev int64, ok bool, handled bool) {
	i := skipJSONWS(b, 0)
	if i >= len(b) || b[i] != '{' {
		return false, "", 0, false, false
	}
	i = skipJSONWS(b, i+1)
	var seenTop uint8
	for {
		if i >= len(b) || b[i] == '}' {
			return false, "", 0, false, false
		}
		key, next, esc, sok := scanSimpleJSONString(b, i)
		if !sok {
			if esc {
				return false, "", 0, false, false
			}
			return false, "", 0, false, true
		}
		i = skipJSONWS(b, next)
		if i >= len(b) || b[i] != ':' {
			return false, "", 0, false, true
		}
		i = skipJSONWS(b, i+1)
		switch key {
		case "pepPolicyRevision":
			if seenTop&1 != 0 {
				return false, "", 0, false, true
			}
			seenTop |= 1
			v, n, uok := scanJSONUint(b, i)
			if !uok || v == 0 || v > math.MaxInt64 {
				return false, "", 0, false, true
			}
			rev = int64(v)
			i = n
		case "results":
			if seenTop&2 != 0 || i >= len(b) || b[i] != '[' {
				return false, "", 0, false, true
			}
			seenTop |= 2
			i = skipJSONWS(b, i+1)
			if i >= len(b) || b[i] != '{' {
				return false, "", 0, false, true
			}
			i = skipJSONWS(b, i+1)
			var seenItem uint8
			for {
				ikey, inext, iesc, isok := scanSimpleJSONString(b, i)
				if !isok {
					if iesc {
						return false, "", 0, false, false
					}
					return false, "", 0, false, true
				}
				i = skipJSONWS(b, inext)
				if i >= len(b) || b[i] != ':' {
					return false, "", 0, false, true
				}
				i = skipJSONWS(b, i+1)
				switch ikey {
				case "allowed":
					if seenItem&1 != 0 {
						return false, "", 0, false, true
					}
					seenItem |= 1
					bv, n, bok := scanJSONBool(b, i)
					if !bok {
						return false, "", 0, false, true
					}
					allowed = bv
					i = n
				case "reason":
					if seenItem&2 != 0 {
						return false, "", 0, false, true
					}
					seenItem |= 2
					sv, n, sesc, ssok := scanSimpleJSONString(b, i)
					if !ssok {
						if sesc {
							return false, "", 0, false, false
						}
						return false, "", 0, false, true
					}
					reason = sv
					i = n
				default:
					return false, "", 0, false, true
				}
				i = skipJSONWS(b, i)
				if i >= len(b) {
					return false, "", 0, false, true
				}
				if b[i] == '}' {
					i++
					break
				}
				if b[i] != ',' {
					return false, "", 0, false, true
				}
				i = skipJSONWS(b, i+1)
			}
			if seenItem != 3 {
				return false, "", 0, false, true
			}
			i = skipJSONWS(b, i)
			if i >= len(b) || b[i] != ']' {
				return false, "", 0, false, true
			}
			i++
		default:
			return false, "", 0, false, true
		}
		i = skipJSONWS(b, i)
		if i >= len(b) {
			return false, "", 0, false, true
		}
		if b[i] == '}' {
			i = skipJSONWS(b, i+1)
			if i != len(b) || seenTop != 3 {
				return false, "", 0, false, true
			}
			return allowed, reason, rev, true, true
		}
		if b[i] != ',' {
			return false, "", 0, false, true
		}
		i = skipJSONWS(b, i+1)
	}
}
