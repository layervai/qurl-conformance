package conformance

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestShortLinkV1Commitments(t *testing.T) {
	var vectors struct {
		Cases []struct {
			Name        string `json:"name"`
			Original    string `json:"original_link"`
			Fingerprint string `json:"fingerprint"`
			Short       string `json:"short_link"`
			Length      int    `json:"short_link_length"`
		} `json:"commitment_cases"`
		Rejects []struct {
			Name        string `json:"name"`
			Original    string `json:"original_link"`
			Fingerprint string `json:"fingerprint"`
		} `json:"substitution_cases"`
		FormatRejects []struct {
			Name  string `json:"name"`
			Short string `json:"short_link"`
		} `json:"format_rejects"`
	}
	if err := json.Unmarshal(ShortLinkV1Vectors(), &vectors); err != nil {
		t.Fatal(err)
	}
	hash := func(original string) string {
		sum := sha256.Sum256([]byte("NHP-QURL-SHORT-V1\x00" + original))
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	for _, c := range vectors.Cases {
		if hash(c.Original) != c.Fingerprint || c.Short != "https://qurl.link/#s1."+c.Fingerprint || len(c.Short) != c.Length || c.Length != 65 {
			t.Fatalf("changed commitment: %s", c.Name)
		}
	}
	for _, c := range vectors.Rejects {
		if hash(c.Original) == c.Fingerprint {
			t.Fatalf("accepted substitution: %s", c.Name)
		}
	}
	for _, c := range vectors.FormatRejects {
		const prefix = "https://qurl.link/#s1."
		id, ok := strings.CutPrefix(c.Short, prefix)
		raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
		if ok && len(id) == 43 && err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == id {
			t.Fatalf("valid format rejection: %s", c.Name)
		}
	}
}
