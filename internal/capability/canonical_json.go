package capability

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"
)

// Typed catalog order stays intact; nested NEW raw metadata has semantic JSON order.
func canonicalCapabilityMetadata(c capability) (capability, error) {
	if binding := c.Request.ScopeBinding; binding != nil && binding.DenialResponse != nil {
		copy := *binding
		denial := *binding.DenialResponse
		var err error
		denial.Body, err = canonicalMetadataValue(denial.Body)
		if err != nil {
			return c, err
		}
		copy.DenialResponse = &denial
		c.Request.ScopeBinding = &copy
	}
	if c.DataConditions == nil {
		return c, nil
	}
	policy := *c.DataConditions
	policy.Rules = append([]dataConditionRule(nil), policy.Rules...)
	for i := range policy.Rules {
		var err error
		policy.Rules[i].Value, err = canonicalMetadataValue(policy.Rules[i].Value)
		if err != nil {
			return c, err
		}
		policy.Rules[i].DefaultValue, err = canonicalMetadataValue(policy.Rules[i].DefaultValue)
		if err != nil {
			return c, err
		}
	}
	if policy.DenialResponse != nil {
		denial := *policy.DenialResponse
		var err error
		denial.Body, err = canonicalMetadataValue(denial.Body)
		if err != nil {
			return c, err
		}
		policy.DenialResponse = &denial
	}
	c.DataConditions = &policy
	return c, nil
}
func canonicalMetadataValue(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if !utf8.Valid(raw) || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || rejectDuplicateJSONKeys(raw) != nil {
		return nil, errors.New("invalid canonical metadata")
	}
	var value any
	if err := strictJSON(raw, &value); err != nil {
		return nil, err
	}
	// NEW raw metadata explicitly escapes JS separators before typed embedding:
	// json v1 preserves raw bytes while json v2 re-escapes them. Contract JSON
	// separately decodes this value and emits its own UTF8 separator convention.
	canonical, err := contractJSON(value)
	if err != nil {
		return nil, err
	}
	canonical = bytes.ReplaceAll(canonical, []byte("\u2028"), []byte(`\u2028`))
	return bytes.ReplaceAll(canonical, []byte("\u2029"), []byte(`\u2029`)), nil
}
func typedCatalogJSON(value any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// Grant's contract digest emits literal separators; escaped backslash pairs stay literal.
func contractJSON(value any) ([]byte, error) {
	data, err := typedCatalogJSON(value)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); {
		if data[i] == '\\' && i+1 < len(data) {
			if i+6 <= len(data) && (string(data[i:i+6]) == `\u2028` || string(data[i:i+6]) == `\u2029`) {
				if data[i+5] == '8' {
					out = append(out, []byte("\u2028")...)
				} else {
					out = append(out, []byte("\u2029")...)
				}
				i += 6
				continue
			}
			out = append(out, data[i:i+2]...)
			i += 2
			continue
		}
		out = append(out, data[i])
		i++
	}
	return out, nil
}
