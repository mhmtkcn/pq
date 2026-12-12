// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"reflect"
	"strings"
	"testing"
)

func TestExternalHosts(t *testing.T) {
	html := `<html><head>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
<script src="//cdn.example-cdn.net/app.js"></script>
<script src="/local.js"></script>
<img src="https://img.example.org/a.png">
<img src="https://static.example.com/self.png">
<iframe src="https://www.youtube.com/embed/x"></iframe>
<a href="https://not-loaded.example.net/">links are not loads</a>
<script src="https://cdn.example-cdn.net/again.js"></script>
</head></html>`
	got := externalHosts(html, "example.com")
	want := []string{"cdn.example-cdn.net", "www.youtube.com", "fonts.googleapis.com", "img.example.org"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("externalHosts = %v, want %v", got, want)
	}
}

func TestAddrFact(t *testing.T) {
	a := addrResult{tested: 3, pq: 2, v4: 2, v6: 1, classical: []string{"192.0.2.9"}, failed: []string{"2001:db8::1"}}
	f := a.fact()
	for _, s := range []string{"2 of 3 accept ML-KEM", "2 IPv4", "1 IPv6", "1 unreachable"} {
		if !strings.Contains(f, s) {
			t.Errorf("fact %q missing %q", f, s)
		}
	}
}

// A Go TLS server only negotiates RSA key exchange if it is configured to,
// so this checks that the probe tells the two apart.
func TestRSAKex(t *testing.T) {
	c := NewChecker(false)
	ctx := context.Background()
	host, port := startTLS(t, nil, tls.VersionTLS12)
	if _, err := c.rsaKex(ctx, host, port); err == nil {
		t.Fatalf("default Go server should refuse RSA key exchange")
	}
}

func TestAddressSpreadLocal(t *testing.T) {
	c := NewChecker(false)
	host, port := startTLS(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS13)
	r := c.addressSpread(context.Background(), host, port)
	if r.tested != 1 || r.pq != 1 || len(r.classical) != 0 {
		t.Fatalf("addressSpread = %+v, want 1 of 1 post-quantum", r)
	}
	host, port = startTLS(t, []tls.CurveID{tls.X25519}, tls.VersionTLS13)
	r = c.addressSpread(context.Background(), host, port)
	if r.tested != 1 || r.pq != 0 || len(r.classical) != 1 {
		t.Fatalf("addressSpread = %+v, want 0 of 1", r)
	}
}
