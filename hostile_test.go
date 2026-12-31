// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A server can split its handshake into one-byte pieces. Every piece is
// compared with all the others, so tens of thousands kept a CPU core busy.
func TestQUICFragmentsBounded(t *testing.T) {
	held := map[uint64][]byte{}
	var err error
	for off := uint64(1); off < 20000 && err == nil; off += 2 {
		f := appendVarint([]byte{0x06}, off)
		err = quicFrames(append(f, 1, 0xAA), held)
	}
	if !errors.Is(err, errTooLong) || len(held) > maxQUICPieces {
		t.Fatalf("%d pieces held, err %v", len(held), err)
	}
}

// The same with empty or ChangeCipherSpec records over TCP.
func TestTLSRecordsBounded(t *testing.T) {
	flood := bytes.Repeat([]byte{20, 3, 3, 0, 1, 1}, 100000)
	r := bytes.NewReader(flood)
	h := &hsReader{r: r}
	if _, _, err := h.next(); !errors.Is(err, errTooLong) {
		t.Fatalf("err = %v after %d bytes", err, len(flood)-r.Len())
	}
}

// The tested site decides where its homepage redirects. Follow it only over
// HTTPS to the normal port, so it can't aim us at other services.
func TestHomepageRedirectTargets(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://www.example.com/":     true,
		"https://example.com:443/home": true,
		"https://example.com:6379/":    false,
		"http://example.com/":          false,
		"http://example.com:22/":       false,
		"https://user:pw@example.com/": false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := safeRedirect(&http.Request{URL: u}); got != want {
			t.Errorf("%s: followed = %v, want %v", raw, got, want)
		}
	}
}

// Forged DNS replies that arrive before the real one are skipped: the ID and
// the question both have to match what was asked.
func TestDNSIgnoresForgedReplies(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	reply := func(q []byte, name string, id uint16) []byte {
		b, _, _ := buildQuery(name, typeDNSKEY)
		binary.BigEndian.PutUint16(b, id)
		b[2] |= 0x80
		return b
	}
	go func() {
		buf := make([]byte, 512)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		id := binary.BigEndian.Uint16(buf[:n])
		pc.WriteTo(reply(buf[:n], "example.com", id+1), from) // wrong ID
		pc.WriteTo(reply(buf[:n], "evil.test", id), from)     // wrong question
		pc.WriteTo([]byte{1}, from)                           // junk
		pc.WriteTo(reply(buf[:n], "EXAMPLE.com", id), from)   // the answer
	}()
	q, id, _ := buildQuery("example.com", typeDNSKEY)
	got, err := exchange(context.Background(), pc.LocalAddr().String(), q, false)
	if err != nil || binary.BigEndian.Uint16(got) != id || !bytes.Contains(got, []byte("EXAMPLE")) {
		t.Fatalf("got %q, %v", got, err)
	}
}

// A damaged subscriber list is set aside, not replaced by an empty one at
// the next save.
func TestDamagedWatchListKept(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watches.json")
	if err := os.WriteFile(path, []byte(`{"watches":[{"email":"a@x.test"`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := openWatches(dir, nil, "")
	if err := s.saveLocked(); err != nil {
		t.Fatal(err)
	}
	kept, _ := filepath.Glob(path + ".damaged-*")
	if len(kept) != 1 {
		t.Fatalf("damaged copies: %v", kept)
	}
	if b, _ := os.ReadFile(kept[0]); !strings.Contains(string(b), "a@x.test") {
		t.Fatalf("copy lost its content: %q", b)
	}
}

// Slow loris: a client that sends half a request is disconnected.
func TestHalfRequestIsDropped(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := newHTTPServer("", http.NotFoundHandler())
	s.ReadHeaderTimeout = 200 * time.Millisecond
	go s.Serve(ln)
	defer s.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("GET / HTTP/1.1\r\nHost: x"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1024)); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("still connected")
		}
	}
}

// Without -public-url the address comes from the Host header. Drawing a
// share image takes real CPU time, so made-up hosts must share one image.
func TestShareImageIgnoresMadeUpHosts(t *testing.T) {
	s, err := newServer(serverConfig{powBits: 18, maxConc: 1})
	if err != nil {
		t.Fatal(err)
	}
	h := s.routes()
	for _, host := range []string{"a.test", "b.test", "c.test"} {
		r := httptest.NewRequest("GET", "/og/site.png", nil)
		r.Host = host
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, r); w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Fatalf("%s: %d", host, w.Code)
		}
	}
	if n := len(s.ogCards.m); n != 1 {
		t.Fatalf("drew %d images for one card", n)
	}
}
