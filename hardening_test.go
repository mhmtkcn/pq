// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Some proxies add their X-Forwarded-For as a second header line instead of
// extending the visitor's own. The last line is the one to trust.
func TestClientIPSeparateForwardedLines(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Add("X-Forwarded-For", "6.6.6.6") // sent by the visitor
	r.Header.Add("X-Forwarded-For", "198.51.100.7")
	if got := clientIP(r, true); got != "198.51.100.7" {
		t.Fatalf("clientIP = %q, want the address our proxy added", got)
	}
}

// The redirect goes to the HTTPS port, whatever port the request came in on.
func TestRedirectDropsPlainPort(t *testing.T) {
	for host, want := range map[string]string{
		"example.com":        "https://example.com/a?b=c",
		"example.com:80":     "https://example.com/a?b=c",
		"example.com:8080":   "https://example.com/a?b=c",
		"[2001:db8::1]:8080": "https://[2001:db8::1]/a?b=c",
		"[2001:db8::1]":      "https://[2001:db8::1]/a?b=c",
	} {
		r := httptest.NewRequest("GET", "/a?b=c", nil)
		r.Host = host
		w := httptest.NewRecorder()
		redirectToHTTPS(w, r)
		if got := w.Header().Get("Location"); got != want {
			t.Errorf("Host %q: redirected to %q, want %q", host, got, want)
		}
	}
}

// Connections that send nothing, or stop halfway, must not be kept forever.
func TestServersTimeOut(t *testing.T) {
	s := newHTTPServer(":0", http.NotFoundHandler())
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.IdleTimeout <= 0 || s.WriteTimeout <= 0 {
		t.Fatalf("missing timeout: header %v, read %v, idle %v, write %v", s.ReadHeaderTimeout, s.ReadTimeout, s.IdleTimeout, s.WriteTimeout)
	}
	if s.WriteTimeout < 80*time.Second {
		t.Fatalf("write timeout %v would cut off a slow check", s.WriteTimeout)
	}
}

// Our own HTTPS also accepts the NIST-curve hybrids, so a client limited to
// those (CNSA 2.0) isn't pushed down to classical key exchange, and browsers
// still get X25519MLKEM768.
func TestServerOffersEveryHybrid(t *testing.T) {
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	cert := tmp.TLS.Certificates[0]
	tmp.Close()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = serverTLSConfig(&certReloader{cert: &cert})
	srv.StartTLS()
	defer srv.Close()
	for _, tc := range []struct {
		offer []tls.CurveID
		want  tls.CurveID
	}{
		{[]tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384, tls.CurveP256}, tls.SecP384r1MLKEM1024},
		{[]tls.CurveID{tls.SecP256r1MLKEM768, tls.CurveP256}, tls.SecP256r1MLKEM768},
		{browserGroups, tls.X25519MLKEM768},
	} {
		c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, CurvePreferences: tc.offer})
		if err != nil {
			t.Fatal(err)
		}
		if got := c.ConnectionState().CurveID; got != tc.want {
			t.Errorf("offered %v: got %v, want %v", tc.offer, got, tc.want)
		}
		c.Close()
	}
}

// A server so old that it only does RSA key exchange is not ready. It used
// to be reported as an error, because our client didn't offer it a cipher.
func TestRSAOnlyServerIsNotReady(t *testing.T) {
	h, p := rsaOnlyServer(t, tls.VersionTLS12)
	pr := NewChecker(false).probe(context.Background(), h, p, false)
	it := tlsItem(h, h, pr)
	if it.Status != StNotReady {
		t.Fatalf("got %s (%s), want %s", it.Status, it.Summary, StNotReady)
	}
	if !pr.cacheable() {
		t.Error("a clear answer should be cacheable")
	}
}

// The same server on TLS 1.0 must not be credited with refusing old TLS.
func TestOldTLSFoundWithRSASuites(t *testing.T) {
	h, p := rsaOnlyServer(t, tls.VersionTLS10)
	if err := NewChecker(false).oldTLS(context.Background(), h, p); handshakeFinding(err) != "Accepted" {
		t.Fatalf("TLS 1.0 server: %s (%v)", handshakeFinding(err), err)
	}
	h, p = startTLS(t, nil, 0) // Go refuses TLS 1.0/1.1 by default
	if err := NewChecker(false).oldTLS(context.Background(), h, p); handshakeFinding(err) != "Refused" {
		t.Fatalf("modern server: %s (%v)", handshakeFinding(err), err)
	}
}

func rsaOnlyServer(t *testing.T, ver uint16) (host, port string) {
	t.Helper()
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = &tls.Config{MinVersion: ver, MaxVersion: ver, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}}
	s.StartTLS()
	t.Cleanup(s.Close)
	h, p, _ := net.SplitHostPort(s.Listener.Addr().String())
	return h, p
}

// An ML-DSA certificate is post-quantum and must not be called classical.
func TestMLDSACertificateIsNotClassical(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pq.test"}, DNSNames: []string{"pq.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	st := &tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{leaf}}
	it := tlsItem("pq.test:443", "pq.test", tlsProbe{pq: true, classic: st})
	if got := it.Facts["Certificate key"]; got != "ML-DSA-65 (post-quantum)" {
		t.Errorf("Certificate key = %q", got)
	}
	if got := it.Facts["Post-quantum certificate"]; !strings.HasPrefix(got, "Yes") {
		t.Errorf("Post-quantum certificate = %q", got)
	}
}

// The CBOM lists what was seen. It used to say X25519 for every classical
// server, whatever group the server really picked.
func TestCBOMReportsObservedGroup(t *testing.T) {
	refs := func(b CBOM) (out []string) {
		for _, c := range b.Components {
			out = append(out, c.Ref)
		}
		return out
	}
	h, p := startTLS(t, []tls.CurveID{tls.CurveP384}, 0)
	it := tlsItem(h+":443", h, NewChecker(false).probe(context.Background(), h, p, false))
	b := BuildCBOM(&Report{Domain: "x.test", Sections: []Section{{ID: "web", Items: []Item{it}}}})
	if got := refs(b); !contains(got, "alg:P-384") || contains(got, "alg:X25519") {
		t.Errorf("P-384 server: %v", got)
	}
	// Nothing observed: list no group rather than a guess, and no empty ref.
	b = BuildCBOM(&Report{Domain: "x.test", Sections: []Section{{ID: "ssh", Items: []Item{{Target: "x.test:22", Status: StNotReady,
		Facts: map[string]string{"Key exchange": "Classical only", "Cipher": "TLS_AES_128_GCM_SHA256"}}}}}})
	if got := refs(b); contains(got, "alg:X25519") {
		t.Errorf("unknown group: %v", got)
	}
	for _, c := range b.Components {
		if c.Crypto.Protocol == nil {
			continue
		}
		for _, cs := range c.Crypto.Protocol.CipherSuites {
			if contains(cs.Algorithms, "") {
				t.Errorf("empty algorithm reference in %+v", cs)
			}
		}
	}
}

// Alert emails carry links that confirm or stop monitoring, so they must not
// leave the machine unencrypted when a mail server doesn't offer STARTTLS.
func TestMailerRequiresTLS(t *testing.T) {
	addr := plainSMTP(t)
	if err := requireMailTLS("smtp.example.com", false); err == nil {
		t.Error("a remote mail server without STARTTLS was accepted")
	}
	if err := requireMailTLS("smtp.example.com", true); err != nil {
		t.Error(err)
	}
	m := &Mailer{Host: addr, From: "PQ <a@x.test>"}
	if err := m.send("b@x.test", "hi", "body", ""); err != nil {
		t.Errorf("a relay on this machine needs no TLS: %v", err)
	}
}

// A mail server that accepts the connection and then says nothing used to
// hold a sending slot forever; sixteen of those stopped all invitations.
func TestMailerGivesUpOnSilentServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	m := &Mailer{Host: ln.Addr().String(), From: "a@x.test", timeout: 200 * time.Millisecond}
	done := make(chan error, 1)
	go func() { done <- m.send("b@x.test", "hi", "body", "") }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("no error from a silent server")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("send never returned")
	}
}

// plainSMTP is a mail server without STARTTLS.
func plainSMTP(t *testing.T) string {
	t.Helper()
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
			go func() {
				defer c.Close()
				c.Write([]byte("220 x\r\n"))
				data := false
				for sc := bufio.NewScanner(c); sc.Scan(); {
					switch line := sc.Text(); {
					case data && line != ".":
					case line == "DATA":
						data = true
						c.Write([]byte("354 go\r\n"))
					case line == "QUIT":
						c.Write([]byte("221 bye\r\n"))
						return
					default:
						data = false
						c.Write([]byte("250 ok\r\n"))
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// A sender address that can't be read is an error, not a crash.
func TestMailerBadSender(t *testing.T) {
	m := &Mailer{Host: plainSMTP(t), From: "not an address"}
	if err := m.send("b@x.test", "hi", "body", ""); err == nil {
		t.Fatal("no error for an unreadable sender address")
	}
}
