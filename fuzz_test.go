// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

// Everything else that reads text or bytes chosen by someone outside.
func FuzzUntrustedInput(f *testing.F) {
	f.Add([]byte(`<title>Bank</title><meta name="description" content="x"><script src="//cdn.test/a.js">`))
	f.Add([]byte(`h3=":443"; ma=86400`))
	f.Add([]byte("https://www.Example.com:8443/path?q#f"))
	f.Add([]byte{22, 3, 3, 0, 4, 2, 0, 0, 0})
	f.Add([]byte("max-age=\"31536000\"; includeSubDomains"))
	f.Fuzz(func(t *testing.T, b []byte) {
		before := panicsRecovered.Load()
		s := string(b)
		if d, ok := normalizeDomain(s); ok {
			if again, ok := normalizeDomain(d); !ok && !strings.HasPrefix(d, "www.") || ok && again != strings.TrimPrefix(d, "www.") {
				t.Fatalf("normalizeDomain(%q) = %q, then %q", s, d, again)
			}
			if strings.ContainsAny(d, "/\\ <>\"'&?#%:@\r\n") {
				t.Fatalf("unsafe domain %q", d)
			}
		}
		c := cleanText(s)
		if strings.ContainsFunc(c, unsafeRune) {
			t.Fatalf("cleanText(%q) = %q", s, c)
		}
		if out := clip(c, 20); utf8.ValidString(c) && !utf8.ValidString(out) {
			t.Fatalf("clip broke a character: %q", out)
		}
		if h := bytes.IndexByte([]byte(mdText.Replace(s)), '<'); h >= 0 {
			t.Fatalf("live HTML in %q", mdText.Replace(s))
		}
		h3Port(&httpInfo{altSvc: s})
		hstsEnabled(s)
		homepageText(s)
		externalHosts(s, "example.com")
		parseHTTPSRR(b)
		q, _, _ := buildQuery("example.com", 1)
		answersQuery(q, b)
		serverShare13(bytes.NewReader(b))
		serverShare12(bytes.NewReader(b))
		assemble(map[uint64][]byte{0: b, 1: b})
		baseDomain(s)
		if panicsRecovered.Load() != before {
			t.Fatalf("a parser panicked on %x", b)
		}
	})
}
