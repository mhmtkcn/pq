// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func solve(t *testing.T, challenge string, bits int) string {
	for i := 0; i < 1<<24; i++ {
		n := strconv.FormatInt(int64(i), 36)
		sum := sha256.Sum256([]byte(challenge + ":" + n))
		if leadingZeroBits(sum[:]) >= bits {
			return n
		}
	}
	t.Fatal("no nonce found")
	return ""
}

func TestProofOfWork(t *testing.T) {
	p := newPowIssuer(10)
	ch := p.issue(p.bits)
	if p.verify(ch, "nope", 10) == nil {
		t.Fatal("accepted a wrong nonce")
	}
	n := solve(t, ch, 10)
	if err := p.verify(ch, n, 10); err != nil {
		t.Fatalf("rejected a valid proof: %v", err)
	}
	if p.verify(ch, n, 10) == nil {
		t.Fatal("accepted the same proof twice")
	}
	other := newPowIssuer(10) // different key: forged challenges fail
	if err := other.verify(p.issue(p.bits), n, 10); err == nil {
		t.Fatal("accepted a challenge from another server")
	}
	// lowering the difficulty inside the challenge breaks the signature
	if p.verify("1.1.abcd."+p.sign("1.1.abcd"), "x", 10) == nil {
		t.Fatal("accepted an expired, too-easy challenge")
	}
}

func TestDestLimiter(t *testing.T) {
	d := newDestLimiter(5)
	for i := 0; i < 5; i++ {
		if !d.allow("192.0.2.1") {
			t.Fatalf("connection %d refused under the limit", i)
		}
	}
	if d.allow("192.0.2.1") {
		t.Fatal("6th connection in a minute allowed")
	}
	if !d.allow("192.0.2.2") {
		t.Fatal("another server should have its own budget")
	}
	var none *destLimiter
	if !none.allow("x") {
		t.Fatal("nil limiter must allow")
	}
}

// The checker's dialer must refuse to connect once a server's budget is used.
func TestCheckerRespectsTargetLimit(t *testing.T) {
	c := NewChecker(false)
	c.LimitTargets(2)
	host, port := startTLS(t, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := c.handshake(ctx, host, port, false, &tls.Config{InsecureSkipVerify: true}); err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
	}
	if _, err := c.handshake(ctx, host, port, false, &tls.Config{InsecureSkipVerify: true}); !errors.Is(err, errTargetBusy) {
		t.Fatalf("third handshake: got %v, want errTargetBusy", err)
	}
}

func TestWindowLimiter(t *testing.T) {
	l := newWindowLimiter(2, time.Minute)
	if !l.allow("a") || !l.allow("a") || l.allow("a") {
		t.Fatal("window limiter allowed more than 2")
	}
	if !l.allow("b") {
		t.Fatal("keys must be independent")
	}
}

func TestBaseDomain(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "example.com", "a.b.example.com": "example.com",
		"x.example.co.uk": "example.co.uk", "shop.example.com.br": "example.com.br",
		"www.edgeuno.com": "edgeuno.com",
	} {
		if got := baseDomain(in); got != want {
			t.Errorf("baseDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientIPBehindProxy(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.7")
	if got := clientIP(r, true); got != "203.0.113.7" {
		t.Fatalf("clientIP = %q, want the proxy-added last hop", got)
	}
	if got := clientIP(r, false); got != "127.0.0.1" {
		t.Fatalf("clientIP without trust = %q", got)
	}
}

// One visitor can't hold more than a couple of running checks, an IPv6
// visitor is counted by network, and the puzzle gets harder with use.
func TestPerVisitorLimits(t *testing.T) {
	run := newRunning(2)
	if !run.start("a") || !run.start("a") || run.start("a") {
		t.Fatal("a third running check for one visitor should be refused")
	}
	if !run.start("b") {
		t.Fatal("another visitor is not affected")
	}
	run.done("a")
	if !run.start("a") {
		t.Fatal("a slot frees up when a check finishes")
	}

	for in, want := range map[string]string{
		"203.0.113.7":          "203.0.113.7",
		"::ffff:203.0.113.7":   "203.0.113.7",
		"2001:db8:1:2:aaaa::1": "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb::9": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
		"fe80::1%eth0":         "fe80::/64",
		"not an address":       "not an address",
	} {
		if got := visitorKey(in); got != want {
			t.Errorf("visitorKey(%q) = %q, want %q", in, got, want)
		}
	}

	p := newPowIssuer(18)
	for recent, want := range map[int]int{0: 18, 3: 18, 4: 19, 8: 20, 16: 22, 500: 22} {
		if got := p.bitsFor(recent); got != want {
			t.Errorf("bitsFor(%d) = %d, want %d", recent, got, want)
		}
	}
	easy := newPowIssuer(4)
	ch := easy.issue(4)
	var nonce string
	for i := 0; ; i++ {
		nonce = strconv.Itoa(i)
		if sum := sha256.Sum256([]byte(ch + ":" + nonce)); leadingZeroBits(sum[:]) >= 4 {
			break
		}
	}
	if err := easy.verify(ch, nonce, 6); err == nil {
		t.Error("an easy puzzle must not pass once a harder one is required")
	}
	if err := easy.verify(ch, nonce, 4); err != nil {
		t.Errorf("valid proof refused: %v", err)
	}

	lim := newWindowLimiter(5, time.Hour)
	lim.allow("x")
	lim.allow("x")
	if lim.count("x") != 2 || lim.count("y") != 0 {
		t.Errorf("count = %d, %d", lim.count("x"), lim.count("y"))
	}
}
