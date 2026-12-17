// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A server that supports X25519MLKEM768 but picks X25519 whenever the client
// offers it too must come out "partial": browsers offer both. Go's own server
// follows the client's order, so the test server switches config per client.
func TestPreference(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := &tls.Config{Certificates: srv.TLS.Certificates}
		for _, g := range hi.SupportedCurves {
			if g == tls.X25519 {
				cfg.CurvePreferences = []tls.CurveID{tls.X25519}
				return cfg, nil
			}
		}
		return cfg, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	h, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	pr := NewChecker(false).probe(context.Background(), h, p, false)
	it := tlsItem(h, h, pr)
	t.Logf("%s: %s %v", it.Status, it.Summary, it.Facts["Key exchange"])
	if !pr.pq || pr.preferred() || it.Status != StPartial {
		t.Fatalf("got %s (pq %v, preferred %v), want partial", it.Status, pr.pq, pr.preferred())
	}
}

// The hand-made ClientHello must be accepted by a real TLS 1.3 stack: Go's
// server answers a HelloRetryRequest for X25519MLKEM768 and refuses ML-KEM-1024.
func TestGroupAccepted(t *testing.T) {
	c := NewChecker(false)
	// Use a known group set, independent of Go's evolving TLS defaults.
	h, p := startTLS(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, 0)
	for g, want := range map[uint16]bool{grpX25519MLKEM768: true, 0x001d: true, grpMLKEM1024: false, grpSecP384r1MLKEM1024: false} {
		got, err := c.groupAccepted(context.Background(), h, p, g, nil)
		if err != nil || got != want {
			t.Errorf("%s: got %v (%v), want %v", groupNames[g], got, err, want)
		}
	}
	h384, p384 := startTLS(t, []tls.CurveID{tls.SecP384r1MLKEM1024}, 0)
	if got, err := c.groupAccepted(context.Background(), h384, p384, grpSecP384r1MLKEM1024, nil); err != nil || !got {
		t.Errorf("SecP384r1MLKEM1024-only server: got %v (%v), want true", got, err)
	}
	// a server limited to classical groups refuses the hybrid group
	h2, p2 := startTLS(t, []tls.CurveID{tls.X25519}, 0)
	if got, _ := c.groupAccepted(context.Background(), h2, p2, grpX25519MLKEM768, nil); got {
		t.Error("classical-only server reported as accepting X25519MLKEM768")
	}
	// and the same probe works through STARTTLS
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	cert := srv.TLS.Certificates
	srv.Close()
	h3, p3 := fakeSMTP(t, &tls.Config{Certificates: cert})
	if got, err := c.groupAccepted(context.Background(), h3, p3, grpX25519MLKEM768, smtpPre); !got {
		t.Errorf("STARTTLS group probe: %v %v", got, err)
	}
}

func TestParseServerHelloRejectsJunk(t *testing.T) {
	for _, b := range [][]byte{{22, 3, 3, 0, 1, 2}, {21, 3, 3, 0, 2, 2, 40}, {99, 3, 3, 0, 0}} {
		if _, err := parseServerHello(strings.NewReader(string(b))); err == nil {
			t.Errorf("%x accepted", b)
		}
	}
}

func FuzzParseServerHello(f *testing.F) {
	f.Add([]byte{22, 3, 3, 0, 4, 2, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) { parseServerHello(strings.NewReader(string(b))) })
}

// fakeSSH sends an identification line and a KEXINIT with the given kex list.
func fakeSSH(t *testing.T, kex string) (string, string) {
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
				fmt.Fprint(c, "SSH-2.0-OpenSSH_9.9 test\r\n")
				bufio.NewReader(c).ReadString('\n')
				payload := append([]byte{20}, make([]byte, 16)...)
				payload = binary.BigEndian.AppendUint32(payload, uint32(len(kex)))
				payload = append(payload, kex...)
				for i := 0; i < 9; i++ { // the other name-lists, empty
					payload = binary.BigEndian.AppendUint32(payload, 0)
				}
				payload = append(payload, 0, 0, 0, 0, 0)
				pad := 8 - (len(payload)+5)%8
				if pad < 4 {
					pad += 8
				}
				pkt := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+pad+1))
				pkt = append(pkt, byte(pad))
				pkt = append(pkt, payload...)
				pkt = append(pkt, make([]byte, pad)...)
				c.Write(pkt)
			}(c)
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

func TestSSHKex(t *testing.T) {
	c := NewChecker(false)
	h, p := fakeSSH(t, "mlkem768x25519-sha256,curve25519-sha256,ext-info-s")
	info, err := c.sshKex(context.Background(), h, p)
	if err != nil || containsFold(info.kex, sshPQKex...) != "mlkem768x25519-sha256" {
		t.Fatalf("pq ssh: %+v %v", info, err)
	}
	h, p = fakeSSH(t, "curve25519-sha256,diffie-hellman-group14-sha256")
	info, err = c.sshKex(context.Background(), h, p)
	if err != nil || containsFold(info.kex, sshPQKex...) != "" || !strings.Contains(info.banner, "OpenSSH_9.9") {
		t.Fatalf("classical ssh: %+v %v", info, err)
	}
}

func TestRSABits(t *testing.T) {
	key := append([]byte{3, 1, 0, 1}, append([]byte{0x80}, make([]byte, 255)...)...) // e=65537, 2048-bit n
	if b := rsaBits(key); b != 2048 {
		t.Fatalf("got %d", b)
	}
	if b := rsaBits([]byte{3, 1, 0, 1, 0x7f, 0xff}); b != 15 {
		t.Fatalf("got %d", b)
	}
}

func TestRankSubdomain(t *testing.T) {
	d := "example.com"
	if !(rankSubdomain("login.example.com", d) < rankSubdomain("blog.example.com", d)) {
		t.Fatal("login should outrank blog")
	}
	if !(rankSubdomain("api.example.com", d) < rankSubdomain("x.y.z.example.com", d)) {
		t.Fatal("api should outrank a deep name")
	}
}

func TestWebFixAdvice(t *testing.T) {
	it := Item{}
	webFix(&it, &httpInfo{server: "nginx/1.27"}, false, false, false)
	if len(it.Fix) == 0 || !strings.Contains(it.Fix[0], "ssl_ecdh_curve") {
		t.Fatalf("nginx advice: %v", it.Fix)
	}
	it = Item{}
	webFix(&it, &httpInfo{server: "nginx", cdn: "Akamai"}, false, false, false)
	if !strings.Contains(it.Fix[0], "Akamai") {
		t.Fatalf("CDN advice should win: %v", it.Fix)
	}
	it = Item{}
	webFix(&it, nil, false, false, true)
	if !strings.Contains(it.Fix[0], "first") {
		t.Fatalf("preference advice: %v", it.Fix)
	}
}

func TestBadge(t *testing.T) {
	for _, st := range []string{StReady, StPartial, StNotReady, "not checked yet"} {
		b := string(badgeSVG(st, 87, "A"))
		if !strings.HasPrefix(b, "<svg") || !strings.Contains(b, "PQ Ready") {
			t.Fatalf("%s: %s", st, b)
		}
		// only a ready domain gets the check mark; the others say what they are
		if hasCheck := strings.Contains(b, "<circle"); hasCheck != (st == StReady) {
			t.Errorf("%s: check mark = %v", st, hasCheck)
		}
	}
	if b := string(badgeSVG(StReady, 96, "A+")); !strings.Contains(b, "96/100 · A+") {
		t.Errorf("score missing: %s", b)
	}
}
