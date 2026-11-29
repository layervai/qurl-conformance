package conformance

import (
	"bytes"
	"strings"
	"testing"
)

func TestShortLinkV1Commitments(t *testing.T) {
	v, err := ShortLinkV1()
	if err != nil {
		t.Fatal(err)
	}
	q, err := ParseConformanceFile(QV2Vectors())
	if err != nil {
		t.Fatal(err)
	}
	var frozen string
	for _, c := range q.Classes["transport"].Vectors {
		if c.Name == "accept_valid_qv2_round_trip" {
			frozen = "https://qurl.link/#" + c.TransportFragment
		}
	}
	if frozen == "" {
		t.Fatal("missing frozen transport")
	}
	alphabet := false
	found := false
	for _, c := range v.CommitmentCases {
		alphabet = alphabet || (strings.Contains(c.Fingerprint, "-") && strings.Contains(c.Fingerprint, "_"))
		if c.Name == "committed_transport" {
			found = true
			if c.Original != frozen {
				t.Fatal("committed transport drift")
			}
		}
	}
	if !alphabet {
		t.Fatal("missing URL-safe alphabet coverage")
	}
	if !found {
		t.Fatal("missing committed transport")
	}
}

func TestShortLinkV1ParserFailsClosed(t *testing.T) {
	for _, mutation := range []struct{ old, new string }{
		{`"schema_version": 1`, `"schema_version": 2`},
		{`"separator_byte": 0`, `"separator_byte": 1`},
		{`"format_prefix": "s1."`, `"format_prefix": "s2."`},
		{`"hash": "SHA-256"`, `"hash": "SHA-1"`},
		{`"encoding": "base64url_unpadded"`, `"encoding": "base64"`},
		{`"domain_separation_prefix": "NHP-QURL-SHORT-V1"`, `"domain_separation_prefix": "other"`},
		{`"expect": "reject"`, `"expect": "accept"`},
		{`"short_link_length": 65`, `"short_link_length": 64`},
		{`"fingerprint": "g`, `"fingerprint": "h`},
		{`"artifact":`, `"unknown":`},
	} {
		body := bytes.Replace(ShortLinkV1Vectors(), []byte(mutation.old), []byte(mutation.new), 1)
		if bytes.Equal(body, ShortLinkV1Vectors()) {
			t.Fatal("mutation did not apply")
		}
		if _, err := ParseShortLinkV1File(body); err == nil {
			t.Fatalf("accepted %s", mutation.new)
		}
	}
}
