package conformance

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// ShortLinkV1File pins the exact-byte short-link commitment contract.
type ShortLinkV1File struct {
	Artifact               string                    `json:"artifact"`
	SchemaVersion          int                       `json:"schema_version"`
	DomainSeparationPrefix string                    `json:"domain_separation_prefix"`
	SeparatorByte          int                       `json:"separator_byte"`
	FormatPrefix           string                    `json:"format_prefix"`
	Hash                   string                    `json:"hash"`
	Encoding               string                    `json:"encoding"`
	Description            string                    `json:"description"`
	CommitmentCases        []ShortLinkV1Commitment   `json:"commitment_cases"`
	SubstitutionCases      []ShortLinkV1Substitution `json:"substitution_cases"`
	FormatRejects          []ShortLinkV1FormatReject `json:"format_rejects"`
}

// ShortLinkV1Commitment binds exact original bytes to a complete short link.
type ShortLinkV1Commitment struct {
	Name        string `json:"name"`
	Original    string `json:"original_link"`
	Fingerprint string `json:"fingerprint"`
	Short       string `json:"short_link"`
	Length      int    `json:"short_link_length"`
}

// ShortLinkV1Substitution rejects changed original bytes.
type ShortLinkV1Substitution struct {
	Name        string `json:"name"`
	Original    string `json:"original_link"`
	Fingerprint string `json:"fingerprint"`
	Expect      string `json:"expect"`
	RejectClass string `json:"reject_class"`
}

// ShortLinkV1FormatReject rejects a malformed short link.
type ShortLinkV1FormatReject struct {
	Name        string `json:"name"`
	Short       string `json:"short_link"`
	Expect      string `json:"expect"`
	RejectClass string `json:"reject_class"`
}

// Re-encoding also rejects CR/LF ignored by Go's strict Base64 decoder.
func shortLinkV1Format(link string) bool {
	id, ok := strings.CutPrefix(link, "https://qurl.link/#s1.")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	return ok && len(id) == 43 && err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == id
}

// ParseShortLinkV1File strictly parses and re-derives the artifact's expectations.
func ParseShortLinkV1File(data []byte) (*ShortLinkV1File, error) {
	var v ShortLinkV1File
	if err := strictDecodeArtifact(data, &v); err != nil {
		return nil, fmt.Errorf("conformance: short-link file: %w", err)
	}
	if v.Artifact != "qurl-short-link-v1-vectors" || v.SchemaVersion != 1 || v.DomainSeparationPrefix != "NHP-QURL-SHORT-V1" || v.SeparatorByte != 0 || v.FormatPrefix != "s1." || v.Hash != "SHA-256" || v.Encoding != "base64url_unpadded" || v.Description == "" {
		return nil, errors.New("conformance: invalid short-link contract")
	}
	hash := func(original string) string {
		sum := sha256.Sum256([]byte(v.DomainSeparationPrefix + "\x00" + original))
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	if len(v.CommitmentCases) == 0 || len(v.SubstitutionCases) == 0 || len(v.FormatRejects) == 0 {
		return nil, errors.New("conformance: empty short-link cases")
	}
	for _, c := range v.CommitmentCases {
		if c.Name == "" || hash(c.Original) != c.Fingerprint || c.Short != "https://qurl.link/#s1."+c.Fingerprint || !shortLinkV1Format(c.Short) || len(c.Short) != c.Length || c.Length != 65 {
			return nil, fmt.Errorf("conformance: invalid commitment %q", c.Name)
		}
	}
	for _, c := range v.SubstitutionCases {
		if c.Name == "" || c.Expect != ExpectReject || c.RejectClass != "commitment_mismatch" || !shortLinkV1Format("https://qurl.link/#s1."+c.Fingerprint) || hash(c.Original) == c.Fingerprint {
			return nil, fmt.Errorf("conformance: invalid substitution %q", c.Name)
		}
	}
	for _, c := range v.FormatRejects {
		if c.Name == "" || c.Expect != ExpectReject || c.RejectClass != "format" || shortLinkV1Format(c.Short) {
			return nil, fmt.Errorf("conformance: invalid format reject %q", c.Name)
		}
	}
	return &v, nil
}
