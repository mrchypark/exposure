package capability

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Deployment-local verification profiles never come from token claims or callers.
type credentialProfile struct {
	Algorithm                 string            `json:"algorithm"`
	HeaderType                string            `json:"headerType"`
	SubjectClaim              string            `json:"subjectClaim"`
	SubjectPrefix             string            `json:"subjectPrefix"`
	Claims                    map[string]string `json:"claims"`
	Audiences                 []string          `json:"audiences,omitempty"`
	OnlineAudiences           []string          `json:"onlineAudiences,omitempty"`
	RequiredScopes            []string          `json:"requiredScopes,omitempty"`
	JWKSURL                   string            `json:"jwksURL,omitempty"`
	OnlineMode                string            `json:"onlineMode"`
	OnlineURL                 string            `json:"onlineURL"`
	ClientID                  string            `json:"clientID,omitempty"`
	ClientClaim               string            `json:"clientClaim,omitempty"`
	ClientSecretFile          string            `json:"clientSecretFile,omitempty"`
	AuthorizationScheme       string            `json:"authorizationScheme,omitempty"`
	InputAuthorizationSchemes []string          `json:"inputAuthorizationSchemes,omitempty"`
	ResponseSubjectPointer    string            `json:"responseSubjectPointer,omitempty"`
	ResponseEquals            map[string]string `json:"responseEquals,omitempty"`
	secret                    string
}

func loadCredentialProfiles(file string) ([]credentialProfile, error) {
	b, e := os.ReadFile(file)
	if e != nil {
		return nil, errors.New("cannot read credential verifier file")
	}
	var profiles []credentialProfile
	if len(b) > 65536 || rejectDuplicateJSONKeys(b) != nil || strictJSON(b, &profiles) != nil || len(profiles) == 0 || len(profiles) > 16 {
		return nil, errors.New("invalid credential verifier file")
	}
	var profileFields []map[string]json.RawMessage
	if json.Unmarshal(b, &profileFields) != nil {
		return nil, errors.New("invalid credential verifier file")
	}
	for i := range profiles {
		p := &profiles[i]
		for name, value := range profileFields[i] {
			if strings.EqualFold(name, "inputAuthorizationSchemes") && (name != "inputAuthorizationSchemes" || string(value) == "null") {
				return nil, errors.New("ambiguous input authorization schemes")
			}
		}
		if p.InputAuthorizationSchemes == nil {
			p.InputAuthorizationSchemes = []string{"Bearer"}
		}
		if len(p.InputAuthorizationSchemes) == 0 {
			return nil, errors.New("input authorization schemes required")
		}
		seenSchemes := map[string]bool{}
		for _, scheme := range p.InputAuthorizationSchemes {
			if (scheme != "Bearer" && scheme != "raw-jwt") || seenSchemes[scheme] {
				return nil, errors.New("invalid input authorization scheme")
			}
			seenSchemes[scheme] = true
		}
		if p.SubjectClaim == "" || p.SubjectPrefix == "" || !validText(p.HeaderType, 64) || p.HeaderType == "" || len(p.Claims) == 0 || !validVerificationURL(p.OnlineURL) {
			return nil, errors.New("invalid verifier profile")
		}
		if !validText(p.SubjectPrefix, 256) || strings.TrimSpace(p.SubjectPrefix) != p.SubjectPrefix {
			return nil, errors.New("invalid verifier subject prefix")
		}
		for name, value := range p.Claims {
			if name == "" || value == "" {
				return nil, errors.New("verifier claims require nonempty names and values")
			}
		}
		for pointer, value := range p.ResponseEquals {
			if !validJSONPointer(pointer) || value == "" {
				return nil, errors.New("invalid verifier response assertion")
			}
		}
		if p.OnlineMode == "introspection" {
			if p.ClientClaim == "" {
				p.ClientClaim = "azp"
			}
			if len(p.OnlineAudiences) == 0 {
				return nil, errors.New("introspection audiences required")
			}
			for _, aud := range p.OnlineAudiences {
				if aud == "" || !slices.Contains(p.Audiences, aud) {
					return nil, errors.New("online audiences must be signed token audiences")
				}
			}
			if p.Algorithm != "EdDSA" || !validVerificationURL(p.JWKSURL) || p.Claims["iss"] == "" || p.Claims[p.ClientClaim] != p.ClientID || len(p.Audiences) == 0 || p.ClientID == "" || p.ClientSecretFile == "" || p.AuthorizationScheme != "" || p.ResponseSubjectPointer != "" {
				return nil, errors.New("invalid introspection profile")
			}
			secret, e := os.ReadFile(p.ClientSecretFile)
			if e != nil {
				return nil, errors.New("cannot read introspection credential file")
			}
			p.secret = strings.TrimSpace(string(secret))
			if p.secret == "" || strings.ContainsAny(p.secret, "\r\n") {
				return nil, errors.New("invalid introspection credential")
			}
		} else if p.OnlineMode == "bearer-json" {
			if p.Algorithm != "HS256" || p.JWKSURL != "" || p.ClientID != "" || p.ClientSecretFile != "" || (p.AuthorizationScheme != "raw" && p.AuthorizationScheme != "Bearer") || !validJSONPointer(p.ResponseSubjectPointer) {
				return nil, errors.New("invalid bearer verification profile")
			}
		} else {
			return nil, errors.New("unsupported verifier mode")
		}
	}
	return profiles, nil
}
func validJSONPointer(pointer string) bool {
	if !strings.HasPrefix(pointer, "/") || !validText(pointer, 512) {
		return false
	}
	for i := 0; i < len(pointer); i++ {
		if pointer[i] == '~' {
			i++
			if i == len(pointer) || pointer[i] != '0' && pointer[i] != '1' {
				return false
			}
		}
	}
	return true
}
func validVerificationURL(s string) bool {
	u, e := url.Parse(s)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1")
}
func stringAt(v any, pointer string) string {
	var cur any = v
	for _, part := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")]
	}
	s, _ := cur.(string)
	return s
}
func claimString(m map[string]any, k string) string { s, _ := m[k].(string); return s }
func numericClaim(m map[string]any, k string) int64 {
	n, ok := m[k].(json.Number)
	if !ok {
		return 0
	}
	v, e := n.Int64()
	if e != nil {
		return 0
	}
	return v
}
func audienceMatches(v any, want []string) bool {
	var actual []string
	switch x := v.(type) {
	case string:
		actual = []string{x}
	case []any:
		for _, v := range x {
			s, ok := v.(string)
			if !ok {
				return false
			}
			actual = append(actual, s)
		}
	default:
		return false
	}
	if len(actual) != len(want) {
		return false
	}
	slices.Sort(actual)
	expected := slices.Clone(want)
	slices.Sort(expected)
	for i, s := range actual {
		if s == "" || s != expected[i] || i > 0 && s == actual[i-1] {
			return false
		}
	}
	return true
}
func scopeMatches(v string, want []string) bool {
	got := strings.Fields(v)
	for _, s := range want {
		if !slices.Contains(got, s) {
			return false
		}
	}
	return true
}
func equalScope(a, b string) bool {
	x, y := strings.Fields(a), strings.Fields(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}
func decodeClaims(b []byte) (map[string]any, error) {
	var m map[string]any
	if rejectDuplicateJSONKeys(b) != nil || strictJSON(b, &m) != nil || m == nil {
		return nil, errors.New("invalid credential JSON")
	}
	return m, nil
}

func (p *Proxy) verifiedIdentity(ctx context.Context, r *http.Request, allowOrgless bool) (auth, org, subject, audience string, err error) {
	deny := errors.New("invalid credential")
	if len(r.Header.Values("Authorization")) != 1 || hasAlternateCredential(r) || connectionNominatedAny(r.Header) || len(r.Header.Values("X-Authz-Scope")) != 0 {
		err = deny
		return
	}
	for name := range r.Header {
		n := strings.ToLower(name)
		if strings.HasPrefix(n, "x-grant-") || strings.HasPrefix(n, "x-exposure-") || strings.EqualFold(name, p.cfg.TrustedSubjectHeaderName()) {
			err = deny
			return
		}
	}
	auth = r.Header.Get("Authorization")
	token, inputScheme := auth, "raw-jwt"
	if strings.HasPrefix(auth, "Bearer ") {
		token = strings.TrimPrefix(auth, "Bearer ")
		inputScheme = "Bearer"
	}
	if token == "" || strings.IndexFunc(token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 || len(auth) > 16384 {
		err = deny
		return
	}
	org, err = requestOrganization(r, allowOrgless)
	if err != nil {
		return
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		err = deny
		return
	}
	hb, e := base64.RawURLEncoding.DecodeString(parts[0])
	if e != nil {
		err = deny
		return
	}
	cb, e := base64.RawURLEncoding.DecodeString(parts[1])
	if e != nil {
		err = deny
		return
	}
	header, e := decodeClaims(hb)
	if e != nil {
		err = deny
		return
	}
	if _, ok := header["crit"]; ok {
		err = deny
		return
	}
	if _, ok := header["b64"]; ok {
		err = deny
		return
	}
	claims, e := decodeClaims(cb)
	if e != nil {
		err = deny
		return
	}
	now := time.Now().Unix()
	exp := numericClaim(claims, "exp")
	if exp <= now {
		err = deny
		return
	}
	for _, k := range []string{"nbf", "iat"} {
		if _, ok := claims[k]; ok && (numericClaim(claims, k) <= 0 || numericClaim(claims, k) > now) {
			err = deny
			return
		}
	}
	var selected *credentialProfile
	for i := range p.verifiers {
		v := &p.verifiers[i]
		if claimString(header, "alg") != v.Algorithm || claimString(header, "typ") != v.HeaderType {
			continue
		}
		match := true
		for k, want := range v.Claims {
			if claimString(claims, k) != want {
				match = false
			}
		}
		if len(v.Audiences) > 0 && !audienceMatches(claims["aud"], v.Audiences) {
			match = false
		}
		if !scopeMatches(claimString(claims, "scope"), v.RequiredScopes) {
			match = false
		}
		if match {
			if selected != nil {
				err = deny
				return
			}
			selected = v
		}
	}
	if selected == nil || !slices.Contains(selected.InputAuthorizationSchemes, inputScheme) {
		err = deny
		return
	}
	v := selected
	sub := claimString(claims, v.SubjectClaim)
	if sub == "" || len(v.SubjectPrefix+sub) > 512 || !utf8.ValidString(sub) || strings.IndexFunc(sub, func(r rune) bool { return r <= 32 || r == 127 }) >= 0 {
		err = deny
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if v.JWKSURL != "" {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, v.JWKSURL, nil)
		keys, e := p.verifierJSON(req)
		if e != nil {
			err = deny
			return
		}
		list, _ := keys["keys"].([]any)
		var key ed25519.PublicKey
		count := 0
		for _, item := range list {
			k, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if claimString(k, "kid") == claimString(header, "kid") && claimString(k, "kid") != "" && claimString(k, "kty") == "OKP" && claimString(k, "crv") == "Ed25519" && (claimString(k, "alg") == "" || claimString(k, "alg") == "EdDSA") && (claimString(k, "use") == "" || claimString(k, "use") == "sig") {
				raw, e := base64.RawURLEncoding.DecodeString(claimString(k, "x"))
				if e == nil && len(raw) == ed25519.PublicKeySize {
					key = raw
					count++
				}
			}
		}
		sig, e := base64.RawURLEncoding.DecodeString(parts[2])
		if e != nil || count != 1 || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
			err = deny
			return
		}
	}
	var req *http.Request
	if v.OnlineMode == "introspection" {
		form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
		req, _ = http.NewRequestWithContext(ctx, http.MethodPost, v.OnlineURL, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(v.ClientID, v.secret)
	} else {
		req, _ = http.NewRequestWithContext(ctx, http.MethodPost, v.OnlineURL, bytes.NewReader([]byte("{}")))
		req.Header.Set("Content-Type", "application/json")
		value := "Bearer " + token
		if v.AuthorizationScheme == "raw" {
			value = token
		}
		req.Header.Set("Authorization", value)
	}
	online, e := p.verifierJSON(req)
	if e != nil {
		err = deny
		return
	}
	if v.OnlineMode == "introspection" {
		active, _ := online["active"].(bool)
		if !active || claimString(online, "sub") != sub || claimString(online, "client_id") != v.ClientID || !audienceMatches(online["aud"], v.OnlineAudiences) || numericClaim(online, "exp") != exp || !scopeMatches(claimString(online, "scope"), v.RequiredScopes) || !equalScope(claimString(online, "scope"), claimString(claims, "scope")) {
			err = deny
			return
		}
	} else if stringAt(online, v.ResponseSubjectPointer) != sub {
		err = deny
		return
	}
	for ptr, want := range v.ResponseEquals {
		if stringAt(online, ptr) != want {
			err = deny
			return
		}
	}
	if exp <= time.Now().Unix() {
		err = deny
		return
	}
	subject = v.SubjectPrefix + sub
	if expiry, ok := r.Context().Value(verifiedExpiryKey{}).(*time.Time); ok {
		*expiry = time.Unix(exp, 0)
	}
	audience = p.cfg.TrustedAudienceName()
	return
}
func (p *Proxy) verifierJSON(req *http.Request) (map[string]any, error) {
	client := *p.http
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, e := client.Do(req)
	if e != nil {
		return nil, errors.New("verification unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("verification denied")
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if e != nil || len(b) > 65536 {
		return nil, errors.New("invalid verification response")
	}
	return decodeClaims(b)
}
