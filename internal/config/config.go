package config

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type Config struct {
	ListenAddr, LearnerURL                                                                        string
	LearnerGRPCTarget, LearnerGRPCCAFile, LearnerGRPCServerName                                   string
	BusinessGRPCFile                                                                              string
	StreamGRPCFile                                                                                string
	ReadHeaderTimeout, ReadTimeout, WriteTimeout, IdleTimeout, DependencyTimeout, ShutdownTimeout time.Duration
	MaxHeaderBytes, MaxResponseBytes, MaxConcurrent                                               int
	Proxy                                                                                         ProxyConfig
}

// ProxyConfig is deliberately deployment-local. In particular, Origin is not
// part of Grant's capability catalog and can never be selected by a caller.
// Public-authn quotas are per Exposure process instance; deployment-wide
// enforcement needs an explicitly selected shared limiter and is not implied.
type ProxyConfig struct {
	CredentialVerifiersFile                                            string
	AuthorizationContext                                               bool
	AuthorizationMode, UpstreamToken                                   string
	UpstreamTokenHeader                                                string
	ForwardedAuthorizationHeader                                       string
	ForwardedAuthorizationCapabilities                                 []string
	EnabledCapabilities                                                []string
	Enabled                                                            bool
	DataAddr, AdminAddr                                                string
	ProviderID, PepClientID, Origin, ExpectedCatalogDigest, AppAuthKey string
	AuthnLimiterKey                                                    string
	CredentialMode, PocketBaseCollectionID                             string
	PocketBaseIssuer, PocketBaseApplicationID                          string
	GoauthyIssuer, GoauthyApplicationID                                string
	GoauthyUserClientID, GoauthyUserResourceAudience                   string
	TrustedGatewayKey, TrustedSubjectHeader, TrustedAudience           string
	TrustedClientID                                                    string
	MaxRequestBytes, MaxResponseBytes                                  int64
	PublicAuthnGlobalCapacity, PublicAuthnPeerCapacity                 int
	PublicAuthnGlobalRefill, PublicAuthnPeerRefill                     time.Duration
}

func Load() (Config, error) {
	c := Config{ListenAddr: env("EXPOSURE_ADDR", ":8080"), LearnerURL: os.Getenv("EXPOSURE_GRANT_LEARNER_URL"), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, DependencyTimeout: 5 * time.Second, ShutdownTimeout: 15 * time.Second, MaxHeaderBytes: 32 << 10, MaxResponseBytes: 4 << 20, MaxConcurrent: 128}
	c.LearnerGRPCTarget = os.Getenv("EXPOSURE_GRANT_GRPC_TARGET")
	c.LearnerGRPCCAFile = os.Getenv("EXPOSURE_GRANT_GRPC_CA_FILE")
	c.LearnerGRPCServerName = os.Getenv("EXPOSURE_GRANT_GRPC_SERVER_NAME")
	c.BusinessGRPCFile = os.Getenv("EXPOSURE_BUSINESS_GRPC_FILE")
	c.StreamGRPCFile = os.Getenv("EXPOSURE_STREAM_GRPC_FILE")
	var err error
	for _, x := range []struct {
		name string
		dst  *time.Duration
	}{{"EXPOSURE_READ_HEADER_TIMEOUT", &c.ReadHeaderTimeout}, {"EXPOSURE_READ_TIMEOUT", &c.ReadTimeout}, {"EXPOSURE_WRITE_TIMEOUT", &c.WriteTimeout}, {"EXPOSURE_IDLE_TIMEOUT", &c.IdleTimeout}, {"EXPOSURE_DEPENDENCY_TIMEOUT", &c.DependencyTimeout}, {"EXPOSURE_SHUTDOWN_TIMEOUT", &c.ShutdownTimeout}} {
		if v := os.Getenv(x.name); v != "" {
			*x.dst, err = time.ParseDuration(v)
			if err != nil {
				return Config{}, fmt.Errorf("%s: %w", x.name, err)
			}
		}
	}
	for _, x := range []struct {
		name string
		dst  *int
	}{{"EXPOSURE_MAX_HEADER_BYTES", &c.MaxHeaderBytes}, {"EXPOSURE_MAX_RESPONSE_BYTES", &c.MaxResponseBytes}, {"EXPOSURE_MAX_CONCURRENT", &c.MaxConcurrent}} {
		if v := os.Getenv(x.name); v != "" {
			*x.dst, err = strconv.Atoi(v)
			if err != nil || *x.dst <= 0 {
				return Config{}, fmt.Errorf("%s must be positive", x.name)
			}
		}
	}
	c.Proxy = ProxyConfig{
		CredentialVerifiersFile:      os.Getenv("EXPOSURE_CREDENTIAL_VERIFIERS_FILE"),
		AuthorizationContext:         os.Getenv("EXPOSURE_AUTHORIZATION_CONTEXT") == "true",
		AuthorizationMode:            os.Getenv("EXPOSURE_PROVIDER_AUTHORIZATION_MODE"),
		UpstreamTokenHeader:          os.Getenv("EXPOSURE_PROVIDER_TOKEN_HEADER"),
		ForwardedAuthorizationHeader: os.Getenv("EXPOSURE_FORWARDED_AUTHORIZATION_HEADER"),
		Enabled:                      os.Getenv("EXPOSURE_PROXY_ENABLED") == "true",
		DataAddr:                     env("EXPOSURE_DATA_ADDR", ":8082"), AdminAddr: env("EXPOSURE_ADMIN_ADDR", c.ListenAddr),
		ProviderID: os.Getenv("EXPOSURE_PROVIDER_ID"), PepClientID: os.Getenv("EXPOSURE_PEP_CLIENT_ID"),
		Origin: os.Getenv("EXPOSURE_PROVIDER_ORIGIN"), ExpectedCatalogDigest: os.Getenv("EXPOSURE_EXPECTED_CATALOG_DIGEST"),
		AppAuthKey: os.Getenv("EXPOSURE_GRANT_APP_AUTH_KEY"), AuthnLimiterKey: os.Getenv("EXPOSURE_AUTHN_LIMITER_KEY"),
		CredentialMode: env("EXPOSURE_CREDENTIAL_MODE", "rauthy"), PocketBaseCollectionID: os.Getenv("EXPOSURE_POCKETBASE_COLLECTION_ID"),
		PocketBaseIssuer: os.Getenv("EXPOSURE_POCKETBASE_ISSUER"), PocketBaseApplicationID: os.Getenv("EXPOSURE_POCKETBASE_APPLICATION_ID"),
		GoauthyIssuer: os.Getenv("EXPOSURE_GOAUTHY_ISSUER"), GoauthyApplicationID: os.Getenv("EXPOSURE_GOAUTHY_APPLICATION_ID"),
		GoauthyUserClientID: os.Getenv("EXPOSURE_GOAUTHY_USER_CLIENT_ID"), GoauthyUserResourceAudience: os.Getenv("EXPOSURE_GOAUTHY_USER_RESOURCE_AUDIENCE"),
		TrustedGatewayKey: os.Getenv("EXPOSURE_TRUSTED_GATEWAY_KEY"), TrustedSubjectHeader: os.Getenv("EXPOSURE_TRUSTED_SUBJECT_HEADER"), TrustedAudience: os.Getenv("EXPOSURE_TRUSTED_AUDIENCE"), TrustedClientID: os.Getenv("EXPOSURE_TRUSTED_CLIENT_ID"),
		MaxRequestBytes: int64(c.MaxResponseBytes), MaxResponseBytes: int64(c.MaxResponseBytes),
		PublicAuthnGlobalCapacity: 64, PublicAuthnPeerCapacity: 8, PublicAuthnGlobalRefill: time.Second, PublicAuthnPeerRefill: time.Second,
	}
	c.Proxy.ForwardedAuthorizationCapabilities, err = capabilityIDsCSV(os.Getenv("EXPOSURE_FORWARDED_AUTHORIZATION_CAPABILITIES"))
	if err != nil {
		return Config{}, err
	}
	c.Proxy.EnabledCapabilities, err = capabilityIDsCSV(os.Getenv("EXPOSURE_ENABLED_CAPABILITIES"))
	if err != nil {
		return Config{}, err
	}
	if v := os.Getenv("EXPOSURE_MAX_REQUEST_BYTES"); v != "" {
		n, parseErr := strconv.ParseInt(v, 10, 64)
		if parseErr != nil || n <= 0 || n > int64(c.MaxResponseBytes) {
			return Config{}, fmt.Errorf("EXPOSURE_MAX_REQUEST_BYTES must be positive and at most response limit")
		}
		c.Proxy.MaxRequestBytes = n
	}
	for _, item := range []struct {
		name   string
		target *int
	}{{"EXPOSURE_PUBLIC_AUTHN_GLOBAL_CAPACITY", &c.Proxy.PublicAuthnGlobalCapacity}, {"EXPOSURE_PUBLIC_AUTHN_PEER_CAPACITY", &c.Proxy.PublicAuthnPeerCapacity}} {
		if v := os.Getenv(item.name); v != "" {
			n, parseErr := strconv.Atoi(v)
			if parseErr != nil || n <= 0 || n > 4096 {
				return Config{}, fmt.Errorf("%s must be between 1 and 4096", item.name)
			}
			*item.target = n
		}
	}
	for _, item := range []struct {
		name   string
		target *time.Duration
	}{{"EXPOSURE_PUBLIC_AUTHN_GLOBAL_REFILL", &c.Proxy.PublicAuthnGlobalRefill}, {"EXPOSURE_PUBLIC_AUTHN_PEER_REFILL", &c.Proxy.PublicAuthnPeerRefill}} {
		if v := os.Getenv(item.name); v != "" {
			d, parseErr := time.ParseDuration(v)
			if parseErr != nil || d <= 0 || d > time.Hour {
				return Config{}, fmt.Errorf("%s must be positive and at most one hour", item.name)
			}
			*item.target = d
		}
	}
	if c.LearnerGRPCTarget == "" {
		if c.LearnerGRPCCAFile != "" || c.LearnerGRPCServerName != "" {
			return Config{}, fmt.Errorf("gRPC TLS settings require a target")
		}
		if err = validateFixedOrigin(c.LearnerURL); err != nil {
			return Config{}, fmt.Errorf("learner URL: %w", err)
		}
	} else {
		if !c.Proxy.Enabled {
			return Config{}, fmt.Errorf("gRPC learner requires capability proxy mode")
		}
		host, port, splitErr := net.SplitHostPort(c.LearnerGRPCTarget)
		n, portErr := strconv.Atoi(port)
		if splitErr != nil || host == "" || portErr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port || strings.ContainsAny(host, "/% \t\r\n") {
			return Config{}, fmt.Errorf("invalid gRPC learner target")
		}
		ip := net.ParseIP(host)
		if c.LearnerGRPCCAFile == "" && c.LearnerGRPCServerName == "" {
			if ip == nil || !ip.IsLoopback() {
				return Config{}, fmt.Errorf("plaintext gRPC requires literal loopback")
			}
		} else if c.LearnerGRPCCAFile == "" || c.LearnerGRPCServerName == "" || strings.ContainsAny(c.LearnerGRPCServerName, "/ \t\r\n") {
			return Config{}, fmt.Errorf("gRPC TLS requires CA file and server name")
		}
		if c.LearnerURL != "" {
			if err = validateFixedOrigin(c.LearnerURL); err != nil {
				return Config{}, fmt.Errorf("learner URL: %w", err)
			}
		}
	}
	if c.BusinessGRPCFile != "" && (!c.Proxy.Enabled || c.LearnerGRPCTarget == "" || c.Proxy.CredentialMode != "goauthy" || c.Proxy.GoauthyUserClientID == "" || c.Proxy.GoauthyUserResourceAudience == "") {
		return Config{}, fmt.Errorf("business gRPC requires capability mode, gRPC learner and Goauthy USER profile")
	}
	if c.StreamGRPCFile != "" && (!c.Proxy.Enabled || c.LearnerGRPCTarget == "" || c.Proxy.CredentialMode != "goauthy" || c.Proxy.GoauthyUserClientID == "" || c.Proxy.GoauthyUserResourceAudience == "") {
		return Config{}, fmt.Errorf("stream gRPC requires capability mode, gRPC learner and Goauthy USER profile")
	}
	if c.DependencyTimeout >= c.WriteTimeout {
		return Config{}, fmt.Errorf("dependency timeout must be below write timeout")
	}
	if c.Proxy.Enabled {
		if tokenFile := os.Getenv("EXPOSURE_PROVIDER_TOKEN_FILE"); tokenFile != "" {
			b, err := os.ReadFile(tokenFile)
			if err != nil {
				return Config{}, fmt.Errorf("cannot read provider token file")
			}
			c.Proxy.UpstreamToken = strings.TrimSpace(string(b))
		}
		if err := c.Proxy.ValidateUpstreamAuthorization(); err != nil {
			return Config{}, err
		}
		if err := c.Proxy.ValidateCredentialMode(); err != nil {
			return Config{}, err
		}
		if c.Proxy.ProviderID == "" || c.Proxy.PepClientID == "" || c.Proxy.AppAuthKey == "" || c.Proxy.AuthnLimiterKey == "" || !isDigest(c.Proxy.ExpectedCatalogDigest) {
			return Config{}, fmt.Errorf("proxy provider ID, PEP client ID, app auth key, limiter key, and expected catalog digest are required")
		}
		if c.Proxy.AuthorizationMode != "forward-user" && c.Proxy.AuthorizationMode != "service-token" && c.Proxy.AuthorizationMode != "trusted-identity" {
			return Config{}, fmt.Errorf("proxy requires an explicit provider authorization mode")
		}
		if c.Proxy.DataAddr == c.Proxy.AdminAddr {
			return Config{}, fmt.Errorf("proxy data and admin listeners must differ")
		}
		if err := validateFixedOrigin(c.Proxy.Origin); err != nil {
			return Config{}, fmt.Errorf("provider origin: %w", err)
		}
	}
	return c, nil
}

func (c ProxyConfig) ValidateUpstreamAuthorization() error {
	if err := validateCapabilityIDs(c.EnabledCapabilities); err != nil {
		return err
	}
	if err := validateCapabilityIDs(c.ForwardedAuthorizationCapabilities); err != nil {
		return err
	}
	if c.ForwardedAuthorizationHeader != "" || len(c.ForwardedAuthorizationCapabilities) != 0 {
		header := strings.ToLower(c.ForwardedAuthorizationHeader)
		if len(c.ForwardedAuthorizationCapabilities) == 0 || len(c.ForwardedAuthorizationCapabilities) > 64 || c.CredentialMode != "verified" || c.AuthorizationMode != "service-token" || !validTrustedSubjectHeader(c.ForwardedAuthorizationHeader) || !strings.HasPrefix(header, "x-") || header == strings.ToLower(c.TrustedSubjectHeaderName()) || header == "x-authz-scope" || header == "x-correlation-id" || strings.HasPrefix(header, "x-grant-") || strings.HasPrefix(header, "x-exposure-") || strings.HasPrefix(header, "x-forwarded-") || strings.EqualFold(c.ForwardedAuthorizationHeader, c.UpstreamTokenHeader) {
			return fmt.Errorf("invalid forwarded authorization header configuration")
		}
		for _, id := range c.ForwardedAuthorizationCapabilities {
			if len(c.EnabledCapabilities) > 0 && !slices.Contains(c.EnabledCapabilities, id) {
				return fmt.Errorf("forwarded authorization capability is not enabled")
			}
		}
	}
	if c.UpstreamTokenHeader != "" {
		header := strings.ToLower(c.UpstreamTokenHeader)
		grantAppKey := header == "x-grant-app-auth-key"
		if c.CredentialMode != "verified" || c.AuthorizationMode != "trusted-identity" || (!validTrustedSubjectHeader(c.UpstreamTokenHeader) && !grantAppKey) || !strings.HasPrefix(header, "x-") || header == strings.ToLower(c.TrustedSubjectHeaderName()) || header == "x-authz-scope" || header == "x-correlation-id" || strings.HasPrefix(header, "x-exposure-") || strings.HasPrefix(header, "x-forwarded-") || strings.HasPrefix(header, "x-grant-") && !grantAppKey {
			return fmt.Errorf("invalid provider token header configuration")
		}
		if !validTrustedToken(c.UpstreamToken) {
			return fmt.Errorf("provider token header requires a raw provider token")
		}
		return nil
	}
	if c.AuthorizationMode == "service-token" {
		if c.UpstreamToken == "" || strings.ContainsAny(c.UpstreamToken, " \t\r\n") {
			return fmt.Errorf("service-token mode requires a raw provider token")
		}
	} else if (c.AuthorizationMode != "" && c.AuthorizationMode != "forward-user" && c.AuthorizationMode != "trusted-identity") || c.UpstreamToken != "" {
		return fmt.Errorf("invalid provider authorization configuration")
	}
	if c.AuthorizationMode == "trusted-identity" && c.CredentialMode != "verified" && c.CredentialMode != "trusted" {
		return fmt.Errorf("trusted identity upstream requires verified or trusted credentials")
	}
	return nil
}

func capabilityIDsCSV(raw string) ([]string, error) {
	if len(raw) > 33<<10 {
		return nil, fmt.Errorf("capability list exceeds limit")
	}
	if raw == "" {
		return nil, nil
	}
	ids := strings.Split(raw, ",")
	return ids, validateCapabilityIDs(ids)
}

func validateCapabilityIDs(ids []string) error {
	seen := map[string]bool{}
	size := 0
	for _, id := range ids {
		size += len(id) + 1
		if size > (33<<10)+1 || len(id) > 256 || !validTrustedToken(id) || strings.ContainsAny(id, ",*?[]") || seen[id] {
			return fmt.Errorf("invalid capability list")
		}
		seen[id] = true
	}
	return nil
}

func (c ProxyConfig) ValidateCredentialMode() error {
	if c.CredentialMode == "verified" {
		trusted := c
		trusted.CredentialMode = "trusted"
		trusted.CredentialVerifiersFile = ""
		if c.CredentialVerifiersFile == "" {
			return fmt.Errorf("verified credential mode requires verifier file")
		}
		if c.AuthorizationMode != "service-token" && c.AuthorizationMode != "trusted-identity" {
			return fmt.Errorf("verified credential mode requires service-token or trusted-identity upstream")
		}
		if len(c.TrustedGatewayKey) < 32 {
			return fmt.Errorf("verified mode requires gateway key at least32bytes")
		}
		// The trusted Grant wire authenticates audience from the gateway client ID.
		if c.TrustedAudienceName() != c.TrustedClientIDName() {
			return fmt.Errorf("verified mode requires matching trusted audience and client ID")
		}
		return trusted.ValidateCredentialMode()
	}
	if c.CredentialVerifiersFile != "" {
		return fmt.Errorf("verifier file requires verified credential mode")
	}
	if c.AuthorizationContext && c.AuthorizationMode != "service-token" {
		return fmt.Errorf("authorization context requires service-token upstream")
	}
	if c.GoauthyUserClientID != "" || c.GoauthyUserResourceAudience != "" {
		if c.CredentialMode != "goauthy" {
			return fmt.Errorf("Goauthy user profile requires goauthy credential mode")
		}
		if c.GoauthyUserClientID == c.GoauthyUserResourceAudience {
			return fmt.Errorf("Goauthy user profile requires distinct client and resource metadata")
		}
		for _, value := range []string{c.GoauthyUserClientID, c.GoauthyUserResourceAudience} {
			if value == "" || len(value) > 512 || !utf8.ValidString(value) || strings.TrimSpace(value) != value || strings.IndexFunc(value, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
				return fmt.Errorf("Goauthy user profile requires valid client and resource metadata")
			}
		}
	}
	switch c.CredentialMode {
	case "", "rauthy":
		if c.PocketBaseCollectionID != "" || c.PocketBaseIssuer != "" || c.PocketBaseApplicationID != "" || c.GoauthyIssuer != "" || c.GoauthyApplicationID != "" || c.TrustedGatewayKey != "" || c.TrustedSubjectHeader != "" || c.TrustedAudience != "" || c.TrustedClientID != "" {
			return fmt.Errorf("credential mode has provider-specific configuration")
		}
	case "pocketbase":
		if c.GoauthyIssuer != "" || c.GoauthyApplicationID != "" || c.TrustedGatewayKey != "" || c.TrustedSubjectHeader != "" || c.TrustedAudience != "" || c.TrustedClientID != "" {
			return fmt.Errorf("Goauthy or trusted configuration requires matching credential mode")
		}
		if !PocketBaseID(c.PocketBaseCollectionID) || c.PocketBaseApplicationID == "" || strings.ContainsAny(c.PocketBaseApplicationID, " \t\r\n") {
			return fmt.Errorf("pocketbase credential mode requires fixed collection and application IDs")
		}
		u, err := url.Parse(c.PocketBaseIssuer)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Host != strings.ToLower(u.Host) || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || strings.HasSuffix(u.Host, ":") || (u.Scheme == "http" && u.Port() == "80") || (u.Scheme == "https" && u.Port() == "443") {
			return fmt.Errorf("pocketbase issuer must be a canonical origin without a path or default port")
		}
	case "goauthy":
		if c.PocketBaseCollectionID != "" || c.PocketBaseIssuer != "" || c.PocketBaseApplicationID != "" || c.TrustedGatewayKey != "" || c.TrustedSubjectHeader != "" || c.TrustedAudience != "" || c.TrustedClientID != "" || strings.ContainsAny(c.GoauthyApplicationID, " \t\r\n") {
			return fmt.Errorf("invalid goauthy credential configuration")
		}
		u, err := url.Parse(c.GoauthyIssuer)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Host != strings.ToLower(u.Host) || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || strings.HasSuffix(u.Host, ":") || u.Port() == "443" {
			return fmt.Errorf("goauthy issuer must be a canonical HTTPS origin without a path or default port")
		}
	case "trusted":
		if c.PocketBaseCollectionID != "" || c.PocketBaseIssuer != "" || c.PocketBaseApplicationID != "" || c.GoauthyIssuer != "" || c.GoauthyApplicationID != "" {
			return fmt.Errorf("invalid trusted credential configuration")
		}
		if !validTrustedToken(c.TrustedGatewayKey) {
			return fmt.Errorf("trusted credential mode requires a valid gateway key")
		}
		if c.TrustedSubjectHeader != "" && !validTrustedSubjectHeader(c.TrustedSubjectHeader) {
			return fmt.Errorf("trusted credential mode requires a valid subject header")
		}
		if c.TrustedAudience != "" && !validTrustedToken(c.TrustedAudience) {
			return fmt.Errorf("trusted credential mode requires a valid audience")
		}
		if c.TrustedClientID != "" && !validTrustedToken(c.TrustedClientID) {
			return fmt.Errorf("trusted credential mode requires a valid client ID")
		}
	default:
		return fmt.Errorf("unsupported credential mode")
	}
	return nil
}

// TrustedSubjectHeaderName returns the configured subject header for trusted
// gateway mode, defaulting to X-Operable-Subject.
func (c ProxyConfig) TrustedSubjectHeaderName() string {
	if c.TrustedSubjectHeader != "" {
		return http.CanonicalHeaderKey(c.TrustedSubjectHeader)
	}
	return "X-Operable-Subject"
}

// TrustedAudienceName returns the configured audience identifier for trusted
// gateway mode, defaulting to "gateway" (matching Grant's default client ID).
func (c ProxyConfig) TrustedAudienceName() string {
	if c.TrustedAudience != "" {
		return c.TrustedAudience
	}
	return "gateway"
}

// TrustedClientIDName returns the configured client ID header value
// (X-Grant-Client-ID) for trusted gateway mode, falling back to
// TrustedAudienceName when unset.
func (c ProxyConfig) TrustedClientIDName() string {
	if c.TrustedClientID != "" {
		return c.TrustedClientID
	}
	return c.TrustedAudienceName()
}

func validTrustedToken(v string) bool {
	if v == "" || len(v) > 512 || !utf8.ValidString(v) || strings.TrimSpace(v) != v {
		return false
	}
	return strings.IndexFunc(v, func(r rune) bool { return r <= 32 || r == 127 }) < 0
}

func validTrustedSubjectHeader(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
			return false
		}
	}
	switch http.CanonicalHeaderKey(name) {
	case "Authorization", "Proxy-Authorization", "Cookie", "Host", "Connection", "Content-Length", "Content-Type", "X-Organization-Id", "X-Grant-App-Auth-Key", "X-Grant-Gateway-Key", "X-Correlation-Id":
		return false
	}
	return true
}

func PocketBaseID(v string) bool {
	if v == "" {
		return false
	}
	for _, c := range v {
		if c != '_' && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func isDigest(v string) bool {
	if len(v) != 71 || !strings.HasPrefix(v, "sha256:") || v != strings.ToLower(v) {
		return false
	}
	for _, r := range v[7:] {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func validateFixedOrigin(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || raw == "" || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" || u.RawPath != "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("must be a canonical fixed HTTP(S) origin without credentials, path, query, or fragment")
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return fmt.Errorf("must use a canonical port between 1 and 65535")
		}
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if host != ip.String() {
			return fmt.Errorf("must use canonical IP spelling")
		}
	} else {
		labels := strings.Split(host, ".")
		if len(host) > 253 {
			return fmt.Errorf("hostname is too long")
		}
		for _, label := range labels {
			if !dnsLabel.MatchString(label) {
				return fmt.Errorf("must use a canonical lowercase DNS hostname")
			}
		}
	}
	canonicalHost := host
	if strings.Contains(host, ":") {
		canonicalHost = "[" + host + "]"
	}
	if port != "" {
		canonicalHost = net.JoinHostPort(host, port)
	}
	if raw != u.Scheme+"://"+canonicalHost {
		return fmt.Errorf("must use a canonical fixed origin")
	}
	return nil
}
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
