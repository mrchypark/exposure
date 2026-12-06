package capability

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// This private pre-write result is not an assertion that a mutation was dispatched.
type mutationLookupError struct {
	body    []byte
	headers http.Header
}

func (*mutationLookupError) Error() string { return "mutation metadata not found" }

func writeMutationLookupError(w http.ResponseWriter, err error) bool {
	var lookupError *mutationLookupError
	if !errors.As(err, &lookupError) {
		return false
	}
	for name, values := range lookupError.headers {
		w.Header()[name] = append([]string(nil), values...)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(lookupError.body)
	return true
}

// Reuse the Proxy transport and server credential; never forward caller/context headers.
func (p *Proxy) mutationLookupFor(c capability) mutationLookup {
	return func(ctx context.Context, relativePath, query string, maxBytes uint64) (io.ReadCloser, error) {
		fail := decisionError{http.StatusBadGateway, "dependency_unavailable"}
		if p.origin == nil || p.http == nil || p.cfg.AuthorizationMode != "service-token" || p.cfg.UpstreamToken == "" || maxBytes == 0 || maxBytes > 1<<20 || c.Response.MaxBytes == 0 || p.cfg.MaxResponseBytes <= 0 {
			return nil, fail
		}
		parsed, err := url.Parse(relativePath)
		if err != nil || parsed.Host != "" || parsed.Scheme != "" || parsed.Path != relativePath || !strings.HasPrefix(relativePath, "/") || path.Clean(relativePath) != relativePath || strings.Contains(relativePath, "//") || strings.ContainsAny(relativePath, "?#%\\{}") || !validText(relativePath, 4096) {
			return nil, fail
		}
		values, err := url.ParseQuery(query)
		if err != nil || len(query) > 4096 || values.Encode() != query {
			return nil, fail
		}
		limit := min(maxBytes, c.Response.MaxBytes, uint64(p.cfg.MaxResponseBytes))
		u := *p.origin
		u.Path, u.RawPath, u.RawQuery, u.ForceQuery = relativePath, "", query, false
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, fail
		}
		req.Header.Set("Authorization", p.cfg.UpstreamToken)
		client := *p.http
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := client.Do(req)
		if err != nil {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			return nil, fail
		}
		if resp.Body == nil {
			return nil, fail
		}
		defer resp.Body.Close()
		if connectionNominatedAny(resp.Header) {
			return nil, fail
		}
		notFound := resp.StatusCode == http.StatusNotFound
		admittedNotFound := false
		for _, status := range c.Response.ErrorStatuses {
			admittedNotFound = admittedNotFound || status == http.StatusNotFound
		}
		if resp.StatusCode != http.StatusOK && !(notFound && admittedNotFound) {
			return nil, fail
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
		if err != nil || uint64(len(data)) > limit || ctx.Err() != nil {
			return nil, fail
		}
		if value := resp.Header.Get("Content-Length"); value != "" {
			length, parseErr := strconv.ParseUint(value, 10, 63)
			if parseErr != nil || strings.Trim(value, "0123456789") != "" || length != uint64(len(data)) {
				return nil, fail
			}
		}
		if !notFound {
			return io.NopCloser(bytes.NewReader(data)), nil
		}
		headers := http.Header{}
		for _, name := range c.Response.ForwardHeaders {
			canonical := http.CanonicalHeaderKey(name)
			if (canonical == "Content-Length" || !forbiddenHeader(canonical)) && !strings.HasPrefix(strings.ToLower(canonical), "x-forwarded-") {
				if values := resp.Header.Values(canonical); len(values) != 0 {
					headers[canonical] = append([]string(nil), values...)
				}
			}
		}
		return nil, &mutationLookupError{body: data, headers: headers}
	}
}
