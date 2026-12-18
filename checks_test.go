// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func startTLS(t *testing.T, curves []tls.CurveID, maxVer uint16) (host, port string) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{CurvePreferences: curves, MaxVersion: maxVer}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	h, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return h, p
}

func TestProbe(t *testing.T) {
	c := NewChecker(false)
	cases := []struct {
		name   string
		curves []tls.CurveID
		maxVer uint16
		want   string
	}{
		{"hybrid PQ server", nil, 0, StReady},
		{"classical-only server", []tls.CurveID{tls.X25519, tls.CurveP256}, 0, StNotReady},
		{"TLS 1.2 server", nil, tls.VersionTLS12, StNotReady},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, p := startTLS(t, tc.curves, tc.maxVer)
			it := tlsItem(h, h, c.probe(context.Background(), h, p, false))
			if it.Status != tc.want {
				t.Fatalf("got %s (%s), want %s", it.Status, it.Summary, tc.want)
			}
			t.Logf("%s: %s %v", it.Status, it.Summary, it.Facts)
		})
	}
}

func TestBlocksPrivate(t *testing.T) {
	c := NewChecker(true)
	h, p := startTLS(t, nil, 0)
	it := tlsItem(h, h, c.probe(context.Background(), h, p, false))
	if it.Status != StError {
		t.Fatalf("private address should be refused, got %s", it.Status)
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"https://www.EdgeUno.com/path": "edgeuno.com",
		"mail.example.co.uk.":          "mail.example.co.uk",
		"example.com:443":              "example.com",
	} {
		if got, ok := normalizeDomain(in); !ok || got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"", "localhost", "1.2.3.4", "a..b.com", "-x.com"} {
		if _, ok := normalizeDomain(bad); ok {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestParseDNSKEY(t *testing.T) {
	q, id, _ := buildQuery("example.com", typeDNSKEY)
	// Build a fake response: header copy with QR+AD, one DNSKEY answer alg 13.
	resp := append([]byte{}, q[:len(q)-11]...) // drop OPT
	resp[2], resp[3] = 0x81, 0xA0
	resp[6], resp[7] = 0, 1
	resp[10], resp[11] = 0, 0
	resp = append(resp, 0xC0, 0x0C, 0, 48, 0, 1, 0, 0, 0, 60, 0, 4, 1, 1, 3, 13)
	r, trunc, err := parseDNSKEY(resp, id)
	if err != nil || trunc || len(r.algs) != 1 || r.algs[0] != 13 || !r.validated {
		t.Fatalf("parse: %+v %v %v", r, trunc, err)
	}
}

// fakeSMTP speaks just enough SMTP to upgrade to TLS.
func fakeSMTP(t *testing.T, cfg *tls.Config) (string, string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				fmt.Fprint(c, "220 test ESMTP\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(line, "EHLO"):
						fmt.Fprint(c, "250-test\r\n250 STARTTLS\r\n")
					case strings.HasPrefix(line, "STARTTLS"):
						fmt.Fprint(c, "220 go ahead\r\n")
						tc := tls.Server(c, cfg)
						tc.Handshake()
						tr := bufio.NewReader(tc)
						for {
							l, err := tr.ReadString('\n')
							if err != nil {
								return
							}
							if strings.HasPrefix(l, "EHLO") {
								fmt.Fprint(tc, "250 test\r\n")
							} else {
								fmt.Fprint(tc, "221 bye\r\n")
								return
							}
						}
					}
				}
			}(c)
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

func TestSTARTTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	cert := srv.TLS.Certificates
	srv.Close()
	c := NewChecker(false)
	for name, tc := range map[string]struct {
		curves []tls.CurveID
		want   string
	}{"pq": {nil, StReady}, "classical": {[]tls.CurveID{tls.X25519}, StNotReady}} {
		h, p := fakeSMTP(t, &tls.Config{Certificates: cert, CurvePreferences: tc.curves})
		it := tlsItem(h, h, c.probe(context.Background(), h, p, true))
		if it.Status != tc.want {
			t.Fatalf("%s: got %s (%s)", name, it.Status, it.Summary)
		}
	}
}

// The site's own HTTPS must accept a client that offers only the hybrid
// post-quantum group, and must still accept classical-only clients.
func TestServerIsPostQuantum(t *testing.T) {
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	cert := tmp.TLS.Certificates[0]
	tmp.Close()
	cr := &certReloader{cert: &cert}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = serverTLSConfig(cr)
	srv.StartTLS()
	defer srv.Close()
	h, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	it := tlsItem(h, h, NewChecker(false).probe(context.Background(), h, p, false))
	if it.Status != StReady {
		t.Fatalf("our own server is not post-quantum: %s", it.Summary)
	}
}

// A server that only enables a NIST-curve hybrid is partly ready, not
// classical only.
func TestNISTHybridOnly(t *testing.T) {
	for _, g := range []tls.CurveID{tls.CurveID(grpSecP256r1MLKEM768), tls.CurveID(grpSecP384r1MLKEM1024)} {
		s := httptest.NewUnstartedServer(http.NotFoundHandler())
		s.TLS = &tls.Config{CurvePreferences: []tls.CurveID{g, tls.X25519}}
		s.StartTLS()
		h, p, _ := net.SplitHostPort(s.Listener.Addr().String())
		pr := NewChecker(false).probe(context.Background(), h, p, false)
		it := tlsItem("x:443", h, pr)
		s.Close()
		if it.Status != StPartial || !onlyNISTHybrid(&it) {
			t.Errorf("%s: got %s %q / %q", groupName(g), it.Status, it.Facts["Key exchange"], it.Summary)
		}
		webFix(&it, nil, false, pr.preferred(), pr.supported())
		if !strings.Contains(strings.Join(it.Fix, " "), "Add X25519MLKEM768 to the server") {
			t.Errorf("%s: fix %q", groupName(g), it.Fix)
		}
	}
}
