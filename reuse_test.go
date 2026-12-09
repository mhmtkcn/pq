// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
)

// A Go TLS server makes a fresh key for every handshake, in TLS 1.3 and 1.2.
func TestKeyReuseFreshLocal(t *testing.T) {
	c := NewChecker(false)
	for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		host, port := startTLS(t, []tls.CurveID{tls.X25519}, v)
		r13, r12 := c.keyReuse(context.Background(), host, port)
		got := r13
		if v == tls.VersionTLS12 {
			got = r12
		}
		if got.keys != reuseAttempts || got.repeat != 0 {
			t.Fatalf("TLS %x: got %+v (1.3 %+v, 1.2 %+v), want %d fresh keys", v, got, r13, r12, reuseAttempts)
		}
		fact, fix, reused, ok := reuseFact(r13, r12)
		if !ok || reused || fix != "" || !strings.HasPrefix(fact, "None seen") {
			t.Fatalf("reuseFact = %q %q %v %v", fact, fix, reused, ok)
		}
	}
}

// staticServer answers every ClientHello with the same TLS 1.3 ServerHello,
// like a server that caches its X25519 key.
func staticServer(t *testing.T) (string, string) {
	key := bytes.Repeat([]byte{7}, 32)
	share := append(u16(nil, 0x001d), withLen16(key)...)
	exts := ext(43, []byte{0x03, 0x04})
	exts = append(exts, ext(51, share)...)
	var body []byte
	body = u16(body, 0x0303)
	body = append(body, bytes.Repeat([]byte{1}, 32)...)
	body = append(body, 0)
	body = u16(body, 0x1301)
	body = append(body, 0)
	body = append(body, withLen16(exts)...)
	hs := append([]byte{2, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{22, 3, 3, byte(len(hs) >> 8), byte(len(hs))}, hs...)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var hdr [5]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				io.CopyN(io.Discard, conn, int64(hdr[3])<<8|int64(hdr[4]))
				if hdr[1] == 3 && hdr[2] == 1 {
					conn.Write(rec)
				}
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

func TestKeyReuseFound(t *testing.T) {
	c := NewChecker(false)
	host, port := staticServer(t)
	r13, r12 := c.keyReuse(context.Background(), host, port)
	if r13.keys != reuseAttempts || r13.repeat != reuseAttempts || r13.group != "X25519" {
		t.Fatalf("TLS 1.3 run = %+v, want every key repeated", r13)
	}
	if r12.keys != 0 { // the fake answers TLS 1.2 with a 1.3 ServerHello: no verdict
		t.Fatalf("TLS 1.2 run = %+v, want no verdict", r12)
	}
	fact, fix, reused, ok := reuseFact(r13, r12)
	if !ok || !reused || !strings.HasPrefix(fact, "Found") || !strings.Contains(fact, "4 of 4") || !strings.HasPrefix(fix, fixKeyReuse) {
		t.Fatalf("reuseFact = %q / %q", fact, fix)
	}
	it := Item{Fix: []string{fix}}
	if k := fixKind("web", it, fix); k != "keyreuse" {
		t.Fatalf("fixKind = %q", k)
	}
	if T("fr", actionTitles["keyreuse"]) == actionTitles["keyreuse"] {
		t.Fatalf("action title not translated")
	}
}

func TestCountRepeats(t *testing.T) {
	a, b, c := []byte("a"), []byte("b"), []byte("c")
	for _, tc := range []struct {
		keys [][]byte
		want int
	}{{[][]byte{a, b, c}, 0}, {[][]byte{a, a, b, c}, 2}, {[][]byte{a, a, b, b}, 4}, {[][]byte{a, a, a, a}, 4}} {
		if got := countRepeats(tc.keys); got != tc.want {
			t.Errorf("countRepeats(%q) = %d, want %d", tc.keys, got, tc.want)
		}
	}
	if _, _, _, ok := reuseFact(reuseRun{keys: 1}, reuseRun{}); ok {
		t.Errorf("one key is not enough for a verdict")
	}
}
