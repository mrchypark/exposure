package capability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrchypark/exposure/pkg/pdpbackend"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	tier2MaxScanRows     = 2000
	tier2MaxBatches      = 10
	tier2MinBatchSize    = 100
	tier2MaxBatchSize    = 500
	tier2ChunkSize       = 200
	tier2MaxChunks       = 10
	tier2ChunkConc       = 4
	tier2MaxMode2BSlice  = 200
	maxListPerPage       = 500
	maxBatchCheckChunk   = 500
	defaultListPage      = 1
	defaultListPerPage   = 30
)

func checkAuthFreshness(ctx context.Context, backend pdpbackend.Backend, snapshot *pdpbackend.ScopeSnapshot) error {
	if backend != nil && !backend.IsFresh() {
		return decisionError{http.StatusServiceUnavailable, "not_ready"}
	}
	now := time.Now()
	if expiry, ok := ctx.Value(authorizationExpiryKey{}).(time.Time); ok && !expiry.After(now) {
		return decisionError{502, "dependency_unavailable"}
	}
	if snapshot != nil && !snapshot.NextWindowBoundary.IsZero() && !now.Before(snapshot.NextWindowBoundary) {
		return decisionError{502, "dependency_unavailable"}
	}
	return nil
}

type listPageRequest struct {
	page    int
	perPage int
}

func parseListPageRequest(rawQuery string, p *recordScopePolicy) listPageRequest {
	out := listPageRequest{page: defaultListPage, perPage: defaultListPerPage}
	if p == nil || p.Pagination == nil {
		return out
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return out
	}
	if p.Pagination.PageParameter != "" {
		if v := values.Get(p.Pagination.PageParameter); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				out.page = n
			}
		}
	}
	if p.Pagination.PageSizeParameter != "" {
		if v := values.Get(p.Pagination.PageSizeParameter); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				out.perPage = n
			}
		}
	}
	return out
}

func buildSyntheticEmptyEnvelope(env *recordScopeEnvelope, req listPageRequest) ([]byte, error) {
	if env == nil {
		return nil, errors.New("missing response envelope")
	}
	key := strings.TrimPrefix(env.RecordsPointer, "/")
	doc := map[string]any{
		key: []any{},
	}
	if env.PageField != "" {
		doc[env.PageField] = req.page
	}
	if env.PerPageField != "" {
		doc[env.PerPageField] = req.perPage
	}
	if env.TotalItemsField != "" {
		doc[env.TotalItemsField] = 0
	}
	if env.TotalPagesField != "" {
		doc[env.TotalPagesField] = 0
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func buildListEnvelope(env *recordScopeEnvelope, records []any, req listPageRequest, totalKnown bool, totalItems int) ([]byte, error) {
	if records == nil {
		records = []any{}
	}
	key := strings.TrimPrefix(env.RecordsPointer, "/")
	doc := map[string]any{
		key: records,
	}
	if env.PageField != "" {
		doc[env.PageField] = req.page
	}
	if env.PerPageField != "" {
		doc[env.PerPageField] = req.perPage
	}
	if env.TotalItemsField != "" {
		if totalKnown {
			doc[env.TotalItemsField] = totalItems
		} else {
			doc[env.TotalItemsField] = -1
		}
	}
	if env.TotalPagesField != "" {
		if totalKnown {
			pages := 0
			if totalItems > 0 && req.perPage > 0 {
				pages = (totalItems + req.perPage - 1) / req.perPage
			}
			doc[env.TotalPagesField] = pages
		} else {
			doc[env.TotalPagesField] = -1
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// executeTier2List runs the Tier 2 streaming post-filter (Mode 2A) or bounded
// chunked pushdown + k-way merge (Mode 2B) for overflowed record scopes.
func (p *Proxy) executeTier2List(
	w http.ResponseWriter,
	r *http.Request,
	c *catalog,
	cap capability,
	headers http.Header,
	verifiedOrg string,
	auth string,
	snapshot *pdpbackend.ScopeSnapshot,
	expansions expansionTree,
) (int, string, bool) {
	policy := cap.RecordScope
	if policy == nil || policy.ResponseEnvelope == nil || policy.Pagination == nil || policy.Pagination.PageParameter == "" || policy.Pagination.PageSizeParameter == "" {
		errorJSON(w, 502, "dependency_unavailable")
		return 502, "dependency_unavailable", false
	}
	env := policy.ResponseEnvelope
	grammar, err := grammarFor(policy.Grammar)
	if err != nil {
		errorJSON(w, 502, "dependency_unavailable")
		return 502, "dependency_unavailable", false
	}
	pageReq := parseListPageRequest(r.URL.RawQuery, policy)
	if pageReq.page <= 0 || pageReq.perPage <= 0 || pageReq.perPage > maxListPerPage || (pageReq.page-1) > (math.MaxInt-pageReq.perPage)/pageReq.perPage {
		errorJSON(w, 422, "invalid_request")
		return 422, "invalid_request", false
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		errorJSON(w, 422, "invalid_request")
		return 422, "invalid_request", false
	}
	clientFilter, _, err := scopeClientFilter(values.Get(policy.FilterParameter), policy)
	if err != nil {
		errorJSON(w, 422, "invalid_request")
		return 422, "invalid_request", false
	}
	tenantField := ""
	if policy.ContainerScope != nil {
		tenantField = policy.ContainerScope.TenantField
	}

	var (
		matched    []any
		totalKnown bool
		totalItems int
	)

	// Mode 2B: In-process bounded chunked pushdown + k-way merge when single-tenant
	// (no tenantField), non-container snapshot, 0 < N <= 2000, and requested window <= 200.
	if snapshot != nil && !snapshot.ContainerAllowed && len(snapshot.SortedIDs) > 0 && tenantField == "" && len(snapshot.SortedIDs) <= tier2ChunkSize*tier2MaxChunks && pageReq.page <= tier2MaxMode2BSlice/pageReq.perPage {
		var execErr error
		matched, totalKnown, totalItems, execErr = p.executeTier2Mode2B(r, cap, headers, clientFilter, grammar, snapshot, pageReq, values)
		if execErr != nil {
			status, code := p.writeDecisionError(w, execErr)
			return status, code, status == http.StatusUnauthorized || status == http.StatusForbidden
		}
	} else {
		// Mode 2A: Streaming scan (works for both in-process IDSet and sidecar UserBatchCheck).
		var execErr error
		matched, totalKnown, totalItems, execErr = p.executeTier2Mode2A(r, cap, headers, verifiedOrg, auth, clientFilter, tenantField, grammar, snapshot, pageReq, values)
		if execErr != nil {
			status, code := p.writeDecisionError(w, execErr)
			return status, code, status == http.StatusUnauthorized || status == http.StatusForbidden
		}
	}

	if !totalKnown && policy.Pagination != nil && policy.Pagination.TotalOverflowMode == "strict" {
		errorJSON(w, 502, "dependency_unavailable")
		return 502, "dependency_unavailable", false
	}

	outBytes, err := buildListEnvelope(env, matched, pageReq, totalKnown, totalItems)
	if err != nil {
		errorJSON(w, 502, "dependency_unavailable")
		return 502, "dependency_unavailable", false
	}

	// Optional post-assembly ResponseAuthorization (?expand=...).
	if expansions != nil {
		outBytes, err = p.enforceResponseExpansion(r.Context(), r, c, cap, expansions, outBytes, "", auth, verifiedOrg, snapshot)
		if err != nil {
			status, code := p.writeDecisionError(w, err)
			return status, code, status == http.StatusUnauthorized || status == http.StatusForbidden
		}
	}

	// Final freshness and authorization-expiry re-check immediately before flushing.
	if err := checkAuthFreshness(r.Context(), p.backend, snapshot); err != nil {
		status, code := p.writeDecisionError(w, err)
		return status, code, status == http.StatusUnauthorized || status == http.StatusForbidden
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if !totalKnown {
		w.Header().Set("X-Exposure-Total-Skipped", "true")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(outBytes)
	return http.StatusOK, "", false
}

func (p *Proxy) executeTier2Mode2A(
	r *http.Request,
	cap capability,
	headers http.Header,
	verifiedOrg string,
	auth string,
	clientFilter string,
	tenantField string,
	grammar FilterGrammar,
	snapshot *pdpbackend.ScopeSnapshot,
	pageReq listPageRequest,
	origValues url.Values,
) ([]any, bool, int, error) {
	policy := cap.RecordScope
	env := policy.ResponseEnvelope

	tenantExpr := ""
	if tenantField != "" {
		if verifiedOrg == "" {
			return nil, false, 0, decisionError{502, "dependency_unavailable"}
		}
		tenantExpr = grammar.RenderEquals(tenantField, verifiedOrg)
	}
	scanFilter := grammar.CombineAnd(tenantExpr, clientFilter)
	if uint64(len(scanFilter)) > policy.MaxFilterBytes {
		return nil, false, 0, decisionError{422, "invalid_request"}
	}

	batchSize := pageReq.perPage * 4
	if batchSize < tier2MinBatchSize {
		batchSize = tier2MinBatchSize
	}
	if batchSize > tier2MaxBatchSize {
		batchSize = tier2MaxBatchSize
	}

	skipCount := (pageReq.page - 1) * pageReq.perPage
	wantEnd := skipCount + pageReq.perPage

	initCap := pageReq.perPage
	if initCap > tier2MaxBatchSize {
		initCap = tier2MaxBatchSize
	}
	var (
		collected    = make([]any, 0, initCap)
		totalMatched = 0
		scannedRows  = 0
		reachedEOF   = false
	)

	// Ensure deterministic sort order with rowKey tie-breaker.
	sortVal := ""
	if policy.SortParameter != "" {
		sortVal = origValues.Get(policy.SortParameter)
		if sortVal == "" {
			sortVal = policy.RowKey
		} else if !sortIncludesField(sortVal, policy.RowKey) {
			sortVal = sortVal + "," + policy.RowKey
		}
	}

	for batchNum := 1; batchNum <= tier2MaxBatches; batchNum++ {
		q, err := buildBatchQuery(r.URL.RawQuery, policy, scanFilter, sortVal, batchNum, batchSize)
		if err != nil {
			return nil, false, 0, decisionError{502, "dependency_unavailable"}
		}
		rows, err := p.fetchUpstreamBatch(r.Context(), r, cap, q, headers, env, snapshot)
		if err != nil {
			return nil, false, 0, err
		}
		scannedRows += len(rows)

		allowedMask, err := p.filterBatchRows(r.Context(), cap, rows, auth, verifiedOrg, snapshot)
		if err != nil {
			return nil, false, 0, err
		}
		for i, row := range rows {
			if !allowedMask[i] {
				continue
			}
			if totalMatched >= skipCount && totalMatched < wantEnd {
				collected = append(collected, row)
			}
			totalMatched++
		}

		if len(rows) < batchSize {
			reachedEOF = true
			break
		}
		if scannedRows >= tier2MaxScanRows {
			break
		}
	}

	if reachedEOF {
		return collected, true, totalMatched, nil
	}
	return collected, false, 0, nil
}

func (p *Proxy) executeTier2Mode2B(
	r *http.Request,
	cap capability,
	headers http.Header,
	clientFilter string,
	grammar FilterGrammar,
	snapshot *pdpbackend.ScopeSnapshot,
	pageReq listPageRequest,
	origValues url.Values,
) ([]any, bool, int, error) {
	policy := cap.RecordScope
	env := policy.ResponseEnvelope
	ids := snapshot.SortedIDs
	if len(ids) == 0 {
		return []any{}, true, 0, nil
	}

	// Split IDs into <= 10 chunks of <= 200 IDs.
	var chunks [][]string
	for start := 0; start < len(ids); start += tier2ChunkSize {
		end := start + tier2ChunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunks = append(chunks, ids[start:end])
	}

	perChunkLimit := pageReq.page * pageReq.perPage
	sortVal := ""
	if policy.SortParameter != "" {
		sortVal = origValues.Get(policy.SortParameter)
		if sortVal == "" {
			sortVal = policy.RowKey
		} else if !sortIncludesField(sortVal, policy.RowKey) {
			sortVal = sortVal + "," + policy.RowKey
		}
	}

	type chunkRes struct {
		rows []any
		eof  bool
		err  error
	}
	results := make([]chunkRes, len(chunks))
	chunkCtx, cancelChunks := context.WithCancel(r.Context())
	defer cancelChunks()
	sem := make(chan struct{}, tier2ChunkConc)
	var wg sync.WaitGroup
	for idx, ch := range chunks {
		wg.Add(1)
		go func(i int, chunkIDs []string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-chunkCtx.Done():
				results[i].err = decisionError{502, "dependency_unavailable"}
				return
			}
			defer func() { <-sem }()
			scoped := grammar.RenderIDs(policy.RowKey, chunkIDs)
			combined := grammar.CombineAnd(scoped, clientFilter)
			if uint64(len(combined)) > policy.MaxFilterBytes {
				results[i].err = decisionError{502, "dependency_unavailable"}
				cancelChunks()
				return
			}
			q, err := buildBatchQuery(r.URL.RawQuery, policy, combined, sortVal, 1, perChunkLimit)
			if err != nil {
				results[i].err = decisionError{502, "dependency_unavailable"}
				cancelChunks()
				return
			}
			rows, err := p.fetchUpstreamBatch(chunkCtx, r, cap, q, headers, env, snapshot)
			if err != nil {
				results[i].err = err
				cancelChunks()
				return
			}
			results[i].rows = rows
			results[i].eof = len(rows) < perChunkLimit
		}(idx, ch)
	}
	wg.Wait()

	allEOF := true
	merged := make([]any, 0, perChunkLimit)
	for _, res := range results {
		if res.err != nil {
			return nil, false, 0, res.err
		}
		if !res.eof {
			allEOF = false
		}
		merged = append(merged, res.rows...)
	}

	sortSpec := parseSortSpec(sortVal, policy.RowKey)
	sort.SliceStable(merged, func(i, j int) bool {
		return compareRecords(merged[i], merged[j], sortSpec) < 0
	})

	skip := (pageReq.page - 1) * pageReq.perPage
	if skip >= len(merged) {
		return []any{}, allEOF, len(merged), nil
	}
	end := skip + pageReq.perPage
	if end > len(merged) {
		end = len(merged)
	}
	return merged[skip:end], allEOF, len(merged), nil
}

func (p *Proxy) fetchUpstreamBatch(ctx context.Context, r *http.Request, cap capability, query string, headers http.Header, env *recordScopeEnvelope, snapshot *pdpbackend.ScopeSnapshot) ([]any, error) {
	u := *p.origin
	u.Path = r.URL.Path
	u.RawPath = r.URL.RawPath
	u.RawQuery = query
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	req.Header = headers.Clone()
	if p.cfg.AuthorizationMode == "service-token" {
		req.Header.Set("Authorization", p.cfg.UpstreamToken)
	} else {
		req.Header.Set("Authorization", r.Header.Get("Authorization"))
	}
	req.Header.Set("X-Correlation-ID", randomBinding())
	if err := checkAuthFreshness(ctx, p.backend, snapshot); err != nil {
		return nil, err
	}
	resp, err := p.http.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, decisionError{504, "dependency_timeout"}
		}
		return nil, decisionError{502, "dependency_unavailable"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, decisionError{http.StatusBadGateway, "upstream_rejected"}
	}
	if connectionNominatedAny(resp.Header) {
		return nil, decisionError{http.StatusBadGateway, "dependency_unavailable"}
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	limit := int64(cap.Response.MaxBytes)
	if p.cfg.MaxResponseBytes < limit {
		limit = p.cfg.MaxResponseBytes
	}
	if limit <= 0 {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(b)) > limit || rejectDuplicateJSONKeys(b) != nil {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	var doc any
	if strictJSON(b, &doc) != nil {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	rawItems, ok := batchPointer(doc, env.RecordsPointer)
	if !ok {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	items, ok := rawItems.([]any)
	if !ok {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	return items, nil
}

func (p *Proxy) filterBatchRows(ctx context.Context, cap capability, rows []any, auth, verifiedOrg string, snapshot *pdpbackend.ScopeSnapshot) ([]bool, error) {
	mask := make([]bool, len(rows))
	if len(rows) == 0 {
		return mask, nil
	}
	rowKey := cap.RecordScope.RowKey

	// Fast path: in-process ScopeSnapshot.IDSet (0-copy, ~15ns/row).
	if snapshot != nil {
		if snapshot.ContainerAllowed {
			for i := range mask {
				mask[i] = true
			}
			return mask, nil
		}
		for i, row := range rows {
			m, ok := row.(map[string]any)
			if !ok {
				continue
			}
			id, ok := responseIDValue(m[rowKey])
			if !ok || id == "" {
				continue
			}
			if snapshot.HasID(id) {
				mask[i] = true
			}
		}
		return mask, nil
	}

	// Sidecar path: batch-check candidate row IDs via UserBatchCheck RPC.
	if cap.ActionID == nil || cap.Resource == nil {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	checks := make([]uniqueResponseCheck, 0, len(rows))
	rowToCheck := make([]int, len(rows))
	for i, row := range rows {
		rowToCheck[i] = -1
		m, ok := row.(map[string]any)
		if !ok {
			continue
		}
		id, ok := responseIDValue(m[rowKey])
		if !ok || id == "" {
			continue
		}
		rowToCheck[i] = len(checks)
		checks = append(checks, uniqueResponseCheck{
			Action:       *cap.ActionID,
			ResourceType: cap.Resource.Type,
			ResourceID:   id,
		})
	}
	if len(checks) == 0 {
		return mask, nil
	}
	allowed, err := p.runUserBatchChecks(ctx, checks, auth, verifiedOrg)
	if err != nil {
		return nil, err
	}
	for i, idx := range rowToCheck {
		if idx >= 0 && allowed[idx] {
			mask[i] = true
		}
	}
	return mask, nil
}

func (p *Proxy) runUserBatchChecks(ctx context.Context, checks []uniqueResponseCheck, auth, org string) ([]bool, error) {
	if len(checks) == 0 {
		return nil, nil
	}
	if len(checks) > maxBatchCheckChunk {
		out := make([]bool, len(checks))
		for start := 0; start < len(checks); start += maxBatchCheckChunk {
			end := start + maxBatchCheckChunk
			if end > len(checks) {
				end = len(checks)
			}
			part, err := p.runUserBatchChecksChunk(ctx, checks[start:end], auth, org)
			if err != nil {
				return nil, err
			}
			copy(out[start:end], part)
		}
		return out, nil
	}
	return p.runUserBatchChecksChunk(ctx, checks, auth, org)
}

func (p *Proxy) runUserBatchChecksChunk(ctx context.Context, checks []uniqueResponseCheck, auth, org string) ([]bool, error) {
	// Zero-JSON fast path for in-process PDP backends.
	if direct, ok := p.backend.(pdpbackend.DirectBatchChecker); ok {
		in := make([]pdpbackend.UserCheck, len(checks))
		for i, ch := range checks {
			in[i] = pdpbackend.UserCheck{
				Action:       ch.Action,
				ResourceType: ch.ResourceType,
				ResourceID:   ch.ResourceID,
			}
		}
		out, err := direct.BatchCheckUserDirect(ctx, p.cfg.ProviderID, in, auth, org)
		if err != nil {
			var de decisionError
			if errors.As(err, &de) {
				return nil, de
			}
			switch status.Code(err) {
			case codes.Unauthenticated:
				return nil, decisionError{401, "unauthorized"}
			case codes.PermissionDenied:
				return nil, decisionError{403, "forbidden"}
			case codes.DeadlineExceeded:
				return nil, decisionError{504, "dependency_timeout"}
			}
			return nil, decisionError{502, "dependency_unavailable"}
		}
		if len(out) != len(checks) {
			return nil, decisionError{502, "dependency_unavailable"}
		}
		return out, nil
	}

	type batchReqResource struct {
		Provider string `json:"provider"`
		Type     string `json:"type"`
		ID       string `json:"id"`
	}
	type batchReqItem struct {
		Action   string           `json:"action"`
		Resource batchReqResource `json:"resource"`
	}
	type batchReq struct {
		Checks []batchReqItem `json:"checks"`
	}
	items := make([]batchReqItem, len(checks))
	for i, ch := range checks {
		items[i] = batchReqItem{
			Action: ch.Action,
			Resource: batchReqResource{
				Provider: p.cfg.ProviderID,
				Type:     ch.ResourceType,
				ID:       ch.ResourceID,
			},
		}
	}
	wire, err := json.Marshal(batchReq{Checks: items})
	if err != nil {
		return nil, decisionError{502, "dependency_unavailable"}
	}

	var raw []byte
	if p.backend != nil {
		raw, err = p.backend.BatchCheckProviderUser(ctx, p.cfg.ProviderID, wire, auth, org)
	} else if p.learner != nil {
		raw, err = p.learner.batchCheckProviderUser(ctx, p.cfg.ProviderID, wire, auth, org, p.cfg.AppAuthKey)
	} else if p.grant != "" {
		raw, err = p.httpBatchCheckProviderUser(ctx, wire, auth, org)
	} else {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	if err != nil {
		var de decisionError
		if errors.As(err, &de) {
			return nil, de
		}
		switch status.Code(err) {
		case codes.Unauthenticated:
			return nil, decisionError{401, "unauthorized"}
		case codes.PermissionDenied:
			return nil, decisionError{403, "forbidden"}
		case codes.DeadlineExceeded:
			return nil, decisionError{504, "dependency_timeout"}
		}
		return nil, decisionError{502, "dependency_unavailable"}
	}
	if rejectDuplicateJSONKeys(raw) != nil {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	var resp struct {
		Results           []struct {
			Allowed *bool   `json:"allowed"`
			Reason  *string `json:"reason"`
		} `json:"results"`
		PepPolicyRevision *int64 `json:"pepPolicyRevision"`
	}
	if strictJSON(raw, &resp) != nil || resp.PepPolicyRevision == nil || *resp.PepPolicyRevision <= 0 || len(resp.Results) != len(checks) {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	out := make([]bool, len(checks))
	for i, res := range resp.Results {
		if res.Allowed == nil || res.Reason == nil || *res.Reason == "" {
			return nil, decisionError{502, "dependency_unavailable"}
		}
		out[i] = *res.Allowed
	}
	return out, nil
}

func (p *Proxy) httpBatchCheckProviderUser(ctx context.Context, wire []byte, auth, org string) ([]byte, error) {
	endpoint := p.grant + "/api/v2/providers/" + url.PathEscape(p.cfg.ProviderID) + "/authz/batch-check"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Grant-App-Auth-Key", p.cfg.AppAuthKey)
	req.Header.Set("Authorization", auth)
	if org != "" {
		req.Header.Set("X-Organization-ID", org)
	}
	resp, err := p.http.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, decisionError{504, "dependency_timeout"}
		}
		return nil, decisionError{502, "dependency_unavailable"}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, decisionError{401, "unauthorized"}
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, decisionError{403, "forbidden"}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	return raw, nil
}

// enforceResponseExpansion verifies expanded response references using in-process
// ScopeSnapshot + BatchCheckProviderUser (or sidecar BatchCheckProviderUser),
// returning the (optionally redacted) response bytes.
func (p *Proxy) enforceResponseExpansion(
	ctx context.Context,
	r *http.Request,
	c *catalog,
	cap capability,
	tree expansionTree,
	data []byte,
	rootID string,
	auth string,
	verifiedOrg string,
	snapshot *pdpbackend.ScopeSnapshot,
) ([]byte, error) {
	if err := checkAuthFreshness(ctx, p.backend, snapshot); err != nil {
		return nil, err
	}
	refs, err := collectResponseReferences(c, cap, tree, data, rootID)
	if err != nil {
		return nil, decisionError{502, "dependency_unavailable"}
	}
	if len(refs) == 0 {
		return data, nil
	}
	omitMode := cap.ResponseAuthorization != nil && cap.ResponseAuthorization.UnauthorizedPolicy == "omit"

	// Deduplicate checks and enforce <= 500 distinct child IDs.
	uniqueChecks, refToCheck, err := dedupeResponseReferences(c, refs)
	if err != nil {
		return nil, decisionError{502, "dependency_unavailable"}
	}

	allowedByRef := make([]bool, len(refs))
	if snapshot != nil && p.backend != nil {
		// In-process path: root items verified O(1) via snapshot, child refs via BatchCheckProviderUser.
		childIndices := make([]int, 0, len(uniqueChecks))
		childChecks := make([]uniqueResponseCheck, 0, len(uniqueChecks))
		uniqueAllowed := make([]bool, len(uniqueChecks))
		for i, ref := range refs {
			if ref.ParentIndex == nil {
				if snapshot.ContainerAllowed {
					uniqueAllowed[refToCheck[i]] = true
				} else if snapshot.HasID(ref.ID) {
					uniqueAllowed[refToCheck[i]] = true
				}
			}
		}
		seenChild := make([]bool, len(uniqueChecks))
		for i, ref := range refs {
			if ref.ParentIndex == nil {
				continue
			}
			ci := refToCheck[i]
			if !seenChild[ci] {
				seenChild[ci] = true
				childIndices = append(childIndices, ci)
				childChecks = append(childChecks, uniqueChecks[ci])
			}
		}
		if len(childChecks) > 0 {
			res, err := p.runUserBatchChecks(ctx, childChecks, auth, verifiedOrg)
			if err != nil {
				return nil, err
			}
			for j, ci := range childIndices {
				uniqueAllowed[ci] = res[j]
			}
		}
		for i := range refs {
			allowedByRef[i] = uniqueAllowed[refToCheck[i]]
		}
	} else {
		// Sidecar path: check deduplicated references via UserBatchCheck.
		res, err := p.runUserBatchChecks(ctx, uniqueChecks, auth, verifiedOrg)
		if err != nil {
			return nil, err
		}
		for i := range refs {
			allowedByRef[i] = res[refToCheck[i]]
		}
	}

	if omitMode {
		redacted, err := redactUnauthorizedExpansions(c, cap, tree, data, allowedByRef)
		if err != nil {
			return nil, err
		}
		if err := checkAuthFreshness(ctx, p.backend, snapshot); err != nil {
			return nil, err
		}
		return redacted, nil
	}

	for _, ok := range allowedByRef {
		if !ok {
			return nil, decisionError{403, "forbidden"}
		}
	}
	if err := checkAuthFreshness(ctx, p.backend, snapshot); err != nil {
		return nil, err
	}
	return data, nil
}

func buildBatchQuery(rawQuery string, p *recordScopePolicy, filterExpr, sortExpr string, page, perPage int) (string, error) {
	q := rawQuery
	var err error
	if filterExpr != "" {
		if q, err = replaceRawQueryParam(q, p.FilterParameter, filterExpr); err != nil {
			return "", err
		}
	}
	if p.SortParameter != "" && sortExpr != "" {
		if q, err = replaceRawQueryParam(q, p.SortParameter, sortExpr); err != nil {
			return "", err
		}
	}
	if p.Pagination != nil {
		if p.Pagination.PageParameter != "" {
			if q, err = replaceRawQueryParam(q, p.Pagination.PageParameter, strconv.Itoa(page)); err != nil {
				return "", err
			}
		}
		if p.Pagination.PageSizeParameter != "" {
			if q, err = replaceRawQueryParam(q, p.Pagination.PageSizeParameter, strconv.Itoa(perPage)); err != nil {
				return "", err
			}
		}
		if p.Pagination.SkipTotalParameter != "" {
			if q, err = replaceRawQueryParam(q, p.Pagination.SkipTotalParameter, "true"); err != nil {
				return "", err
			}
		}
	}
	return q, nil
}

func sortIncludesField(sortExpr, field string) bool {
	for _, part := range strings.Split(sortExpr, ",") {
		if strings.HasPrefix(part, "+") || strings.HasPrefix(part, "-") {
			part = part[1:]
		}
		if part == field {
			return true
		}
	}
	return false
}

type sortTerm struct {
	field string
	desc  bool
}

func parseSortSpec(sortExpr, rowKey string) []sortTerm {
	var out []sortTerm
	if sortExpr != "" {
		for _, part := range strings.Split(sortExpr, ",") {
			if part == "" {
				continue
			}
			desc := false
			if strings.HasPrefix(part, "-") {
				desc = true
				part = part[1:]
			} else if strings.HasPrefix(part, "+") {
				part = part[1:]
			}
			out = append(out, sortTerm{field: part, desc: desc})
		}
	}
	if !sortIncludesField(sortExpr, rowKey) {
		out = append(out, sortTerm{field: rowKey, desc: false})
	}
	return out
}

func compareRecords(a, b any, terms []sortTerm) int {
	ma, oka := a.(map[string]any)
	mb, okb := b.(map[string]any)
	if !oka && !okb {
		return 0
	}
	if !oka {
		return -1
	}
	if !okb {
		return 1
	}
	for _, t := range terms {
		cmp := compareJSONValues(ma[t.field], mb[t.field])
		if cmp != 0 {
			if t.desc {
				return -cmp
			}
			return cmp
		}
	}
	return 0
}

func compareJSONValues(a, b any) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return -1
	}
	if b == nil {
		return 1
	}
	switch va := a.(type) {
	case string:
		if vb, ok := b.(string); ok {
			return strings.Compare(va, vb)
		}
	case json.Number:
		if vb, ok := b.(json.Number); ok {
			if ia, ea := va.Int64(); ea == nil {
				if ib, eb := vb.Int64(); eb == nil {
					if ia < ib {
						return -1
					}
					if ia > ib {
						return 1
					}
					return 0
				}
			}
			fa, ea := va.Float64()
			fb, eb := vb.Float64()
			if ea == nil && eb == nil && !math.IsNaN(fa) && !math.IsNaN(fb) {
				if fa < fb {
					return -1
				}
				if fa > fb {
					return 1
				}
				return 0
			}
		}
	case bool:
		if vb, ok := b.(bool); ok {
			if va == vb {
				return 0
			}
			if !va {
				return -1
			}
			return 1
		}
	}
	sa, _ := responseIDValue(a)
	sb, _ := responseIDValue(b)
	return strings.Compare(sa, sb)
}
