// Copyright 2027 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fakeDNS answers every query with one rcode and no records.
func fakeDNS(t *testing.T, rcode byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			end := 12 // keep the header and the question, drop EDNS
			for end < n && b[end] != 0 {
				end += int(b[end]) + 1
			}
			end += 5
			if n < 12 || end > n {
				continue
			}
			r := append([]byte(nil), b[:end]...)
			r[2], r[3] = 0x81, 0x80|rcode
			copy(r[6:12], make([]byte, 6))
			pc.WriteTo(r, from)
		}
	}()
	return pc.LocalAddr().String()
}

func withDNS(t *testing.T, c *Checker, addr string) {
	t.Helper()
	old := resolvers
	resolvers = []string{addr}
	t.Cleanup(func() { resolvers = old })
	c.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", addr)
	}}
}

// A misspelled domain is an error, not a failing grade. One that exists but
// has no address (it may only receive email) is still checked.
func TestMissingDomain(t *testing.T) {
	for _, c := range []struct {
		rcode byte
		want  bool
	}{{rcodeNXDomain, true}, {0, false}, {rcodeServFail, false}} {
		ck := NewChecker(true)
		withDNS(t, ck, fakeDNS(t, c.rcode))
		if got := ck.missing(context.Background(), "nope-zzqx-4471.com"); got != c.want {
			t.Errorf("rcode %d: missing = %v, want %v", c.rcode, got, c.want)
		}
	}

	s, err := newServer(serverConfig{perMin: 9, perHour: 9, targetHourly: 9, targetRate: 9, perVisitor: 2, maxConc: 1})
	if err != nil {
		t.Fatal(err)
	}
	withDNS(t, s.checker, fakeDNS(t, rcodeNXDomain))
	w := httptest.NewRecorder()
	s.check(w, httptest.NewRequest("GET", "/api/check?domain=nope-zzqx-4471.com", nil))
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "doesn't exist") || strings.Contains(w.Body.String(), "score") {
		t.Errorf("got %d %s", w.Code, w.Body)
	}
}

// DNS records alone never earn a grade or a risk level.
func TestNothingTestedIsIncomplete(t *testing.T) {
	r := &Report{Sections: []Section{
		{ID: "web", Items: []Item{{Status: StNA}}},
		{ID: "mail", Items: []Item{{Status: StNA}}},
		{ID: "agility", Items: []Item{{Status: StNotReady}, {Status: StReady}}},
	}}
	r.Score = ComputeScore(r)
	if !r.Score.Incomplete || r.Score.Grade != "Incomplete" {
		t.Errorf("graded with nothing tested: %+v", r.Score)
	}
	if e := execSummary(r); e.Risk != "unknown" {
		t.Errorf("risk = %q, want unknown", e.Risk)
	}
	// A mail-only domain is graded on its mail servers.
	r.Sections[1].Items = []Item{{Status: StReady}}
	if sc := ComputeScore(r); sc.Incomplete {
		t.Errorf("mail-only domain not graded: %+v", sc)
	}
}

// A result with gaps can be shared and exported by whoever got it, but is
// never handed to someone asking for a check.
func TestPartialResultExports(t *testing.T) {
	s, err := newServer(serverConfig{dataDir: t.TempDir(), powBits: 18, maxConc: 1})
	if err != nil {
		t.Fatal(err)
	}
	opt := Options{Subdomains: true}
	at := time.Date(2027, 1, 1, 10, 0, 0, 123456789, time.UTC)
	rep := &Report{Domain: "example.com", CheckedAt: at, Overall: StError, Options: opt, Score: Score{Incomplete: true, Grade: "Incomplete"}}
	stamp, _ := json.Marshal(rep.CheckedAt)
	var asPage string
	json.Unmarshal(stamp, &asPage) // what a page sends back
	s.partial.put(partialKey(cacheKey("example.com", opt), at.Format(time.RFC3339Nano)), rep, partialTTL, 0)

	get := func(h http.HandlerFunc, method, q string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(method, "/?domain=example.com"+q, nil))
		return w
	}
	named := "&at=" + url.QueryEscape(asPage)
	if w := get(s.check, "GET", named); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"partial":true`) || !strings.Contains(w.Body.String(), `"refresh_in_seconds":0`) {
		t.Errorf("check with at: %d %s", w.Code, w.Body)
	}
	if w := get(s.check, "GET", ""); w.Code != http.StatusPreconditionRequired {
		t.Errorf("a plain check reused a result with gaps: %d", w.Code)
	}
	if w := get(s.cbom, "GET", named); w.Code != http.StatusOK {
		t.Errorf("cbom with at: %d", w.Code)
	}
	if w := get(s.cbom, "GET", ""); w.Code != http.StatusNotFound {
		t.Errorf("cbom without at: %d", w.Code)
	}
	w := get(s.snapshotSave, "POST", named)
	var saved struct{ ID string }
	if json.Unmarshal(w.Body.Bytes(), &saved); w.Code != http.StatusOK || s.snaps.load(saved.ID) == nil {
		t.Errorf("snapshot with at: %d %s", w.Code, w.Body)
	}
	if w := get(s.snapshotSave, "POST", "&at=2020-01-01T00:00:00Z"); w.Code != http.StatusNotFound {
		t.Errorf("unknown time was saved: %d", w.Code)
	}
}
