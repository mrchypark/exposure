// Package contracts provides Exposure's strict JSON decoding and digest helpers.
package contracts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
)

var ErrContract = errors.New("contract violation")

// StrictDecode rejects unknown fields and trailing JSON values.
func StrictDecode(data []byte, dst any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	if err := decoder.Decode(dst); err != nil {
		return fmt.Errorf("%w: decode: %v", ErrContract, err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing JSON value", ErrContract)
	}
	return nil
}

// Digest returns the SHA-256 digest of RFC 8785/JCS canonical JSON.
func Digest(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("marshal digest input: %w", err)
	}
	canonical, err := jsoncanonicalizer.Transform(encoded)
	if err != nil {
		return "", fmt.Errorf("canonicalize digest input: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

var lowerHexTable = func() [256]bool {
	var t [256]bool
	for c := byte('0'); c <= '9'; c++ {
		t[c] = true
	}
	for c := byte('a'); c <= 'f'; c++ {
		t[c] = true
	}
	return t
}()

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !lowerHexTable[s[i]] {
			return false
		}
	}
	return true
}

func IsDigest(value string) bool {
	return len(value) == 71 && value[:7] == "sha256:" && isLowerHex(value[7:])
}

// IsPrincipalDigest validates Grant's domain-separated principal identity
// digest. Unlike content and artifact digests, this wire field is exactly the
// lowercase SHA-256 hex output without a "sha256:" prefix.
func IsPrincipalDigest(value string) bool {
	return len(value) == 64 && isLowerHex(value)
}
