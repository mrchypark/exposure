package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mrchypark/exposure/internal/contracts"
)

type Config struct {
	ListenAddr, LearnerURL                                                                        string
	LearnerGRPCTarget, LearnerGRPCCAFile, LearnerGRPCServerName                                   string
	BusinessGRPCFile                                                                              string
	StreamGRPCFile                                                                                string
	ReadHeaderTimeout, ReadTimeout, WriteTimeout, IdleTimeout, DependencyTimeout, ShutdownTimeout time.Duration
	MaxHeaderBytes, MaxResponseBytes, MaxConcurrent                                               int
	Proxy                                                                                         ProxyConfig
	InProcess                                                                                     InProcessConfig
	Sink                                                                                          SinkConfig
}

// InProcessConfig configures an embedded Grant pkg/pdp partition learner and
// local JWKS verifier. Enabled when PartitionEndpoint is non-empty.
type InProcessConfig struct {
	PartitionEndpoint  string
	PartitionToken     string
	DataDir            string
	RefreshInterval    time.Duration
	LongPollWait       time.Duration
	MaxStaleness       time.Duration
	AllowInsecureHTTP  bool
	JWKSURL            string
	JWTIssuer          string
	JWTAudience        string
	JWTClientID        string
	JWKSCacheTTLSecond uint64
}

// Enabled reports whether in-process Grant PDP mode is configured.
func (c InProcessConfig) Enabled() bool {
	return c.PartitionEndpoint != ""
}

// SinkConfig configures the optional, non-blocking asynchronous event sink.
// When URL is empty, the sink is completely disabled with zero runtime overhead.
type SinkConfig struct {
	URL           string
	Token         string
	Kind          string
	Methods       []string
	IncludeDenies bool
	BufferSize    int
	BatchSize     int
	FlushInterval time.Duration
	Timeout       time.Duration
}

// Enabled reports whether the event sink is configured.
func (c SinkConfig) Enabled() bool {
	return c.URL != ""
}

// ProxyConfig is deliberately deployment-local. In particular, Origin is not
// part of Grant's capability catalog and can never be selected by a caller.
// Public-authn quotas are per Exposure process instance; deployment-wide
// enforcement needs an explicitly selected shared limiter and is not implied.
type ProxyConfig struct {
	AuthorizationMode, UpstreamToken                                   string
	Enabled                                                            bool
	DataAddr, AdminAddr                                                string
	ProviderID, PepClientID, Origin, ExpectedCatalogDigest, AppAuthKey string
	AuthnLimiterKey                                                    string
	OAuthProtectedResourceMetadataURL                                  string
	MaxRequestBytes, MaxResponseBytes                                  int64
	PublicAuthnGlobalCapacity, PublicAuthnPeerCapacity                 int
	PublicAuthnGlobalRefill, PublicAuthnPeerRefill                     time.Duration
}

// ValidateOAuthProtectedResourceMetadataURL validates the optional RFC 9728
// protected resource metadata URL advertised in 401 WWW-Authenticate headers.
func (c ProxyConfig) ValidateOAuthProtectedResourceMetadataURL() error {
	raw := c.OAuthProtectedResourceMetadataURL
	if raw == "" {
		return nil
	}
	if len(raw) > 2048 {
		return fmt.Errorf("EXPOSURE_OAUTH_PROTECTED_RESOURCE_METADATA_URL must be at most 2048 bytes")
	}
	if err := validateSinkURL(raw); err != nil {
		return fmt.Errorf("EXPOSURE_OAUTH_PROTECTED_RESOURCE_METADATA_URL: %w", err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("EXPOSURE_OAUTH_PROTECTED_RESOURCE_METADATA_URL: %w", err)
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("EXPOSURE_OAUTH_PROTECTED_RESOURCE_METADATA_URL requires https unless targeting literal loopback")
		}
	}
	return nil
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
		AuthorizationMode: os.Getenv("EXPOSURE_PROVIDER_AUTHORIZATION_MODE"),
		Enabled:           os.Getenv("EXPOSURE_PROXY_ENABLED") == "true",
		DataAddr:          env("EXPOSURE_DATA_ADDR", ":8082"), AdminAddr: env("EXPOSURE_ADMIN_ADDR", c.ListenAddr),
		ProviderID: os.Getenv("EXPOSURE_PROVIDER_ID"), PepClientID: os.Getenv("EXPOSURE_PEP_CLIENT_ID"),
		Origin: os.Getenv("EXPOSURE_PROVIDER_ORIGIN"), ExpectedCatalogDigest: os.Getenv("EXPOSURE_EXPECTED_CATALOG_DIGEST"),
		AppAuthKey: os.Getenv("EXPOSURE_GRANT_APP_AUTH_KEY"), AuthnLimiterKey: os.Getenv("EXPOSURE_AUTHN_LIMITER_KEY"),
		OAuthProtectedResourceMetadataURL: os.Getenv("EXPOSURE_OAUTH_PROTECTED_RESOURCE_METADATA_URL"),
		MaxRequestBytes: int64(c.MaxResponseBytes), MaxResponseBytes: int64(c.MaxResponseBytes),
		PublicAuthnGlobalCapacity: 64, PublicAuthnPeerCapacity: 8, PublicAuthnGlobalRefill: time.Second, PublicAuthnPeerRefill: time.Second,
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
	inProcCfg, err := loadInProcessConfig()
	if err != nil {
		return Config{}, err
	}
	c.InProcess = inProcCfg
	if c.InProcess.Enabled() {
		if !c.Proxy.Enabled {
			return Config{}, fmt.Errorf("in-process PDP requires capability proxy mode")
		}
		if c.LearnerURL != "" || c.LearnerGRPCTarget != "" || c.LearnerGRPCCAFile != "" || c.LearnerGRPCServerName != "" {
			return Config{}, fmt.Errorf("in-process PDP cannot be combined with external learner URL or gRPC target")
		}
	} else if c.LearnerGRPCTarget == "" {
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
	if c.BusinessGRPCFile != "" && (!c.Proxy.Enabled || (c.LearnerGRPCTarget == "" && !c.InProcess.Enabled())) {
		return Config{}, fmt.Errorf("business gRPC requires capability mode and gRPC or in-process PDP")
	}
	if c.StreamGRPCFile != "" && (!c.Proxy.Enabled || (c.LearnerGRPCTarget == "" && !c.InProcess.Enabled())) {
		return Config{}, fmt.Errorf("stream gRPC requires capability mode and gRPC or in-process PDP")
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
		if err := c.Proxy.ValidateOAuthProtectedResourceMetadataURL(); err != nil {
			return Config{}, err
		}
		if c.Proxy.ProviderID == "" || c.Proxy.PepClientID == "" || (!c.InProcess.Enabled() && c.Proxy.AppAuthKey == "") || c.Proxy.AuthnLimiterKey == "" || !contracts.IsDigest(c.Proxy.ExpectedCatalogDigest) {
			return Config{}, fmt.Errorf("proxy provider ID, PEP client ID, app auth key (external mode), limiter key, and expected catalog digest are required")
		}
		if c.Proxy.AuthorizationMode != "forward-user" && c.Proxy.AuthorizationMode != "service-token" {
			return Config{}, fmt.Errorf("proxy requires an explicit provider authorization mode")
		}
		if c.Proxy.DataAddr == c.Proxy.AdminAddr {
			return Config{}, fmt.Errorf("proxy data and admin listeners must differ")
		}
		if err := validateFixedOrigin(c.Proxy.Origin); err != nil {
			return Config{}, fmt.Errorf("provider origin: %w", err)
		}
	}
	sinkCfg, err := loadSinkConfig()
	if err != nil {
		return Config{}, err
	}
	c.Sink = sinkCfg
	return c, nil
}

func loadInProcessConfig() (InProcessConfig, error) {
	ep := strings.TrimSpace(os.Getenv("EXPOSURE_GRANT_PARTITION_ENDPOINT"))
	if ep == "" {
		return InProcessConfig{}, nil
	}
	if err := validateSinkURL(ep); err != nil {
		return InProcessConfig{}, fmt.Errorf("EXPOSURE_GRANT_PARTITION_ENDPOINT: %w", err)
	}
	allowInsecureRaw := strings.TrimSpace(os.Getenv("EXPOSURE_GRANT_PARTITION_ALLOW_INSECURE_HTTP"))
	allowInsecure := false
	switch allowInsecureRaw {
	case "", "false":
	case "true":
		allowInsecure = true
	default:
		return InProcessConfig{}, fmt.Errorf("EXPOSURE_GRANT_PARTITION_ALLOW_INSECURE_HTTP must be true or false")
	}
	cfg := InProcessConfig{
		PartitionEndpoint:  ep,
		DataDir:            strings.TrimSpace(os.Getenv("EXPOSURE_GRANT_PARTITION_DATA_DIR")),
		RefreshInterval:    5 * time.Second,
		LongPollWait:       10 * time.Second,
		MaxStaleness:       30 * time.Second,
		AllowInsecureHTTP:  allowInsecure,
		JWKSURL:            strings.TrimSpace(os.Getenv("EXPOSURE_JWT_JWKS_URL")),
		JWTIssuer:          strings.TrimSpace(os.Getenv("EXPOSURE_JWT_ISSUER")),
		JWTAudience:        strings.TrimSpace(os.Getenv("EXPOSURE_JWT_AUDIENCE")),
		JWTClientID:        strings.TrimSpace(os.Getenv("EXPOSURE_JWT_CLIENT_ID")),
		JWKSCacheTTLSecond: 300,
	}
	if u, err := url.Parse(ep); err == nil && u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if (ip == nil || !ip.IsLoopback()) && !cfg.AllowInsecureHTTP {
			return InProcessConfig{}, fmt.Errorf("EXPOSURE_GRANT_PARTITION_ENDPOINT requires https unless targeting literal loopback or EXPOSURE_GRANT_PARTITION_ALLOW_INSECURE_HTTP=true")
		}
	}
	tokEnv := os.Getenv("EXPOSURE_GRANT_PARTITION_TOKEN")
	tokFile := os.Getenv("EXPOSURE_GRANT_PARTITION_TOKEN_FILE")
	if tokEnv != "" && tokFile != "" {
		return InProcessConfig{}, fmt.Errorf("EXPOSURE_GRANT_PARTITION_TOKEN and EXPOSURE_GRANT_PARTITION_TOKEN_FILE are mutually exclusive")
	}
	if tokFile != "" {
		b, err := os.ReadFile(tokFile)
		if err != nil {
			return InProcessConfig{}, fmt.Errorf("cannot read partition token file")
		}
		cfg.PartitionToken = strings.TrimSpace(string(b))
		if cfg.PartitionToken == "" {
			return InProcessConfig{}, fmt.Errorf("EXPOSURE_GRANT_PARTITION_TOKEN_FILE must not be empty")
		}
	} else {
		cfg.PartitionToken = strings.TrimSpace(tokEnv)
	}
	if cfg.PartitionToken != "" && strings.IndexFunc(cfg.PartitionToken, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) >= 0 {
		return InProcessConfig{}, fmt.Errorf("partition token must contain printable ASCII without whitespace")
	}
	for _, item := range []struct {
		name   string
		target *time.Duration
	}{
		{"EXPOSURE_GRANT_PARTITION_REFRESH_INTERVAL", &cfg.RefreshInterval},
		{"EXPOSURE_GRANT_PARTITION_LONG_POLL_WAIT", &cfg.LongPollWait},
		{"EXPOSURE_GRANT_PARTITION_MAX_STALENESS", &cfg.MaxStaleness},
	} {
		if v := os.Getenv(item.name); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d < 0 {
				return InProcessConfig{}, fmt.Errorf("%s: invalid duration", item.name)
			}
			*item.target = d
		}
	}
	if cfg.RefreshInterval <= 0 {
		return InProcessConfig{}, fmt.Errorf("EXPOSURE_GRANT_PARTITION_REFRESH_INTERVAL must be positive")
	}
	if cfg.MaxStaleness <= 0 || cfg.MaxStaleness > 24*time.Hour {
		return InProcessConfig{}, fmt.Errorf("EXPOSURE_GRANT_PARTITION_MAX_STALENESS must be between 1ns and 24h")
	}
	if cfg.RefreshInterval+cfg.LongPollWait >= cfg.MaxStaleness {
		return InProcessConfig{}, fmt.Errorf("partition refreshInterval + longPollWait must be less than maxStaleness")
	}
	if v := os.Getenv("EXPOSURE_JWT_JWKS_CACHE_TTL_SECONDS"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n == 0 {
			return InProcessConfig{}, fmt.Errorf("EXPOSURE_JWT_JWKS_CACHE_TTL_SECONDS must be positive")
		}
		cfg.JWKSCacheTTLSecond = n
	}
	if err := validateSinkURL(cfg.JWKSURL); err != nil {
		return InProcessConfig{}, fmt.Errorf("EXPOSURE_JWT_JWKS_URL: %w", err)
	}
	if u, err := url.Parse(cfg.JWKSURL); err == nil && u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return InProcessConfig{}, fmt.Errorf("EXPOSURE_JWT_JWKS_URL requires https unless targeting literal loopback")
		}
	}
	if cfg.JWTIssuer == "" {
		return InProcessConfig{}, fmt.Errorf("EXPOSURE_JWT_ISSUER is required for in-process PDP mode")
	}
	return cfg, nil
}

func loadSinkConfig() (SinkConfig, error) {
	rawURL := os.Getenv("EXPOSURE_SINK_URL")
	if rawURL == "" {
		return SinkConfig{}, nil
	}
	if err := validateSinkURL(rawURL); err != nil {
		return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_URL: %w", err)
	}
	sc := SinkConfig{
		URL:           rawURL,
		Kind:          env("EXPOSURE_SINK_KIND", "audit"),
		Methods:       []string{"POST", "PUT", "PATCH", "DELETE"},
		IncludeDenies: true,
		BufferSize:    1024,
		BatchSize:     64,
		FlushInterval: time.Second,
		Timeout:       5 * time.Second,
	}
	if len(sc.Kind) == 0 || len(sc.Kind) > 64 || strings.IndexFunc(sc.Kind, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_')
	}) >= 0 {
		return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_KIND must be 1..64 ASCII token characters")
	}
	tokEnv := os.Getenv("EXPOSURE_SINK_TOKEN")
	tokFile := os.Getenv("EXPOSURE_SINK_TOKEN_FILE")
	if tokEnv != "" && tokFile != "" {
		return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_TOKEN and EXPOSURE_SINK_TOKEN_FILE are mutually exclusive")
	}
	if tokFile != "" {
		b, err := os.ReadFile(tokFile)
		if err != nil {
			return SinkConfig{}, fmt.Errorf("cannot read sink token file")
		}
		sc.Token = strings.TrimSpace(string(b))
		if sc.Token == "" {
			return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_TOKEN_FILE must not be empty")
		}
	} else {
		sc.Token = tokEnv
	}
	if sc.Token != "" {
		if strings.IndexFunc(sc.Token, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) >= 0 {
			return SinkConfig{}, fmt.Errorf("sink token must contain printable ASCII without whitespace")
		}
		u, _ := url.Parse(rawURL)
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "https" && (ip == nil || !ip.IsLoopback()) {
			return SinkConfig{}, fmt.Errorf("sink token requires https unless targeting literal loopback")
		}
	}
	if v := os.Getenv("EXPOSURE_SINK_METHODS"); v != "" {
		parts := strings.Split(v, ",")
		methods := make([]string, 0, len(parts))
		seen := make(map[string]bool, len(parts))
		hasWildcard := false
		for _, p := range parts {
			m := strings.ToUpper(strings.TrimSpace(p))
			if m == "" || len(m) > 16 {
				return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_METHODS contains invalid HTTP method")
			}
			if m == "*" {
				hasWildcard = true
			} else if strings.IndexFunc(m, func(r rune) bool { return r < 'A' || r > 'Z' }) >= 0 {
				return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_METHODS contains invalid HTTP method")
			}
			if !seen[m] {
				seen[m] = true
				methods = append(methods, m)
			}
		}
		if len(methods) == 0 || (hasWildcard && len(methods) > 1) {
			return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_METHODS must list HTTP methods or * alone")
		}
		sc.Methods = methods
	}
	if v := os.Getenv("EXPOSURE_SINK_INCLUDE_DENIES"); v != "" {
		switch v {
		case "true":
			sc.IncludeDenies = true
		case "false":
			sc.IncludeDenies = false
		default:
			return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_INCLUDE_DENIES must be true or false")
		}
	}
	if v := os.Getenv("EXPOSURE_SINK_BUFFER_SIZE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65536 {
			return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_BUFFER_SIZE must be between 1 and 65536")
		}
		sc.BufferSize = n
	}
	if v := os.Getenv("EXPOSURE_SINK_BATCH_SIZE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_BATCH_SIZE must be between 1 and 1000")
		}
		sc.BatchSize = n
	}
	if v := os.Getenv("EXPOSURE_SINK_FLUSH_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 10*time.Millisecond || d > time.Minute {
			return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_FLUSH_INTERVAL must be between 10ms and 1m")
		}
		sc.FlushInterval = d
	}
	if v := os.Getenv("EXPOSURE_SINK_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 100*time.Millisecond || d > time.Minute {
			return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_TIMEOUT must be between 100ms and 1m")
		}
		sc.Timeout = d
	}
	if sc.BatchSize > sc.BufferSize {
		return SinkConfig{}, fmt.Errorf("EXPOSURE_SINK_BATCH_SIZE must not exceed EXPOSURE_SINK_BUFFER_SIZE")
	}
	return sc, nil
}

func (c ProxyConfig) ValidateUpstreamAuthorization() error {
	if c.AuthorizationMode == "service-token" {
		if c.UpstreamToken == "" || strings.IndexFunc(c.UpstreamToken, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) >= 0 {
			return fmt.Errorf("service-token mode requires a raw provider token")
		}
	} else if (c.AuthorizationMode != "" && c.AuthorizationMode != "forward-user") || c.UpstreamToken != "" {
		return fmt.Errorf("invalid provider authorization configuration")
	}
	return nil
}

func isDNSLabel(s string) bool {
	n := len(s)
	if n == 0 || n > 63 {
		return false
	}
	for i := 0; i < n; i++ {
		c := s[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlnum {
			continue
		}
		if c == '-' && i > 0 && i < n-1 {
			continue
		}
		return false
	}
	return true
}

func isCanonicalDNS(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	start := 0
	var lastLabel string
	for i := 0; i <= len(host); i++ {
		if i == len(host) || host[i] == '.' {
			label := host[start:i]
			if !isDNSLabel(label) {
				return false
			}
			lastLabel = label
			start = i + 1
		}
	}
	// Reject all-numeric final labels (RFC 3696 §2) so octal, shorthand,
	// leading-zero, or integer IPv4 spellings cannot bypass IP canonicalization.
	for i := 0; i < len(lastLabel); i++ {
		if lastLabel[i] >= 'a' && lastLabel[i] <= 'z' {
			return true
		}
	}
	return false
}

func validateFixedOrigin(raw string) error {
	var rest string
	if strings.HasPrefix(raw, "https://") {
		rest = raw[8:]
	} else if strings.HasPrefix(raw, "http://") {
		rest = raw[7:]
	} else {
		return fmt.Errorf("must be a canonical fixed HTTP(S) origin without credentials, path, query, or fragment")
	}
	if rest == "" {
		return fmt.Errorf("must be a canonical fixed HTTP(S) origin without credentials, path, query, or fragment")
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '?' || c == '#' || c == '@' || c == '\\' {
			return fmt.Errorf("must be a canonical fixed HTTP(S) origin without credentials, path, query, or fragment")
		}
	}
	var host, port string
	if rest[0] == '[' {
		end := strings.IndexByte(rest, ']')
		if end < 2 {
			return fmt.Errorf("must be a canonical fixed HTTP(S) origin without credentials, path, query, or fragment")
		}
		host = rest[1:end]
		after := rest[end+1:]
		if after != "" {
			if after[0] != ':' || len(after) == 1 {
				return fmt.Errorf("must be a canonical fixed HTTP(S) origin without credentials, path, query, or fragment")
			}
			port = after[1:]
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" || host != addr.String() {
			return fmt.Errorf("must use canonical IP spelling")
		}
	} else {
		if colon := strings.IndexByte(rest, ':'); colon >= 0 {
			host = rest[:colon]
			port = rest[colon+1:]
			if host == "" || port == "" || strings.IndexByte(port, ':') >= 0 {
				return fmt.Errorf("must be a canonical fixed HTTP(S) origin without credentials, path, query, or fragment")
			}
		} else {
			host = rest
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if !addr.Is4() || host != addr.String() {
				return fmt.Errorf("must use canonical IP spelling")
			}
		} else if !isCanonicalDNS(host) {
			return fmt.Errorf("must use a canonical lowercase DNS hostname")
		}
	}
	if port != "" {
		if len(port) > 5 || port[0] == '0' {
			return fmt.Errorf("must use a canonical port between 1 and 65535")
		}
		n := 0
		for i := 0; i < len(port); i++ {
			c := port[i]
			if c < '0' || c > '9' {
				return fmt.Errorf("must use a canonical port between 1 and 65535")
			}
			n = n*10 + int(c-'0')
		}
		if n < 1 || n > 65535 {
			return fmt.Errorf("must use a canonical port between 1 and 65535")
		}
	}
	return nil
}

func validateSinkURL(raw string) error {
	var schemeLen int
	if strings.HasPrefix(raw, "https://") {
		schemeLen = 8
	} else if strings.HasPrefix(raw, "http://") {
		schemeLen = 7
	} else {
		return fmt.Errorf("must be a canonical HTTP(S) URL without credentials, query, or fragment")
	}
	for i := schemeLen; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f || c == '?' || c == '#' || c == '@' || c == '\\' || c == '%' ||
			c == '"' || c == '<' || c == '>' || c == '{' || c == '}' || c == '|' || c == '^' || c == '`' {
			return fmt.Errorf("must be a canonical HTTP(S) URL without credentials, query, or fragment")
		}
	}
	rest := raw[schemeLen:]
	slash := strings.IndexByte(rest, '/')
	origin := raw
	path := ""
	if slash >= 0 {
		origin = raw[:schemeLen+slash]
		path = rest[slash:]
	}
	if err := validateFixedOrigin(origin); err != nil {
		return err
	}
	if path != "" {
		if len(path) > 1 && path[len(path)-1] == '/' {
			return fmt.Errorf("must use a clean path without trailing slash")
		}
		for i := 0; i < len(path); i++ {
			if path[i] == '[' || path[i] == ']' {
				return fmt.Errorf("must use a clean path")
			}
		}
		segStart := 1
		for i := 1; i <= len(path); i++ {
			if i == len(path) || path[i] == '/' {
				seg := path[segStart:i]
				if (seg == "" && len(path) > 1) || seg == "." || seg == ".." {
					return fmt.Errorf("must use a clean path without dot segments")
				}
				segStart = i + 1
			}
		}
	}
	return nil
}
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
