package capability

type backendAuthorizationKey struct{}
type verifiedExpiryKey struct{}
type backendAuthorization struct {
	SchemaVersion  int       `json:"schemaVersion"`
	Subject        string    `json:"subject"`
	ActionID       string    `json:"actionId"`
	ResourceType   string    `json:"resourceType"`
	ResourceID     string    `json:"resourceId"`
	Method         string    `json:"method"`
	Path           string    `json:"path"`
	RawQueryDigest string    `json:"rawQueryDigest"`
	BodyDigest     string    `json:"bodyDigest"`
	RequestBinding string    `json:"requestBinding"`
	ExpiresAt      string    `json:"expiresAt"`
	IDs            *[]string `json:"ids,omitempty"`
	ScopeDigest    string    `json:"scopeDigest,omitempty"`
}
