// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestParseHTTPSRR(t *testing.T) {
	// priority 1, target ".", alpn=h3,h2, ech=<4 bytes>
	d := []byte{0, 1, 0, 0, 1, 0, 6, 2, 'h', '3', 2, 'h', '2', 0, 5, 0, 4, 1, 2, 3, 4}
	r, ok := parseHTTPSRR(d)
	if !ok || r.priority != 1 || r.target != "" || !r.ech || strings.Join(r.alpn, ",") != "h3,h2" {
		t.Fatalf("parseHTTPSRR = %+v, %v", r, ok)
	}
}

func TestParseCAA(t *testing.T) {
	tag, val, ok := parseCAA(append([]byte{0, 5}, []byte("issueletsencrypt.org")...))
	if !ok || tag != "issue" || val != "letsencrypt.org" {
		t.Fatalf("parseCAA = %q %q %v", tag, val, ok)
	}
}

func cert(t *testing.T, days int) *x509.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: now, NotAfter: now.Add(time.Duration(days) * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestChainFacts(t *testing.T) {
	it := Item{Facts: map[string]string{}}
	chainFacts(&it, []*x509.Certificate{cert(t, 90)}, time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC), true)
	if it.Facts["Certificate lifetime"] != "90 days" || len(it.Fix) != 0 {
		t.Fatalf("90-day cert: %v %v", it.Facts, it.Fix)
	}
	if !strings.HasPrefix(it.Facts["Post-quantum certificate"], "No") || !strings.HasPrefix(it.Facts["Certificate chain"], "leaf (ECDSA P-256)") {
		t.Fatalf("facts: %v", it.Facts)
	}
	it = Item{Facts: map[string]string{}}
	chainFacts(&it, []*x509.Certificate{cert(t, 200)}, time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC), true)
	if !strings.Contains(it.Facts["Certificate lifetime"], "capped at 100 days from Mar 2027") || len(it.Fix) != 1 {
		t.Fatalf("200-day cert: %v %v", it.Facts, it.Fix)
	}
}

func TestPQSigName(t *testing.T) {
	if n, ok := pqSigName("2.16.840.1.101.3.4.3.18"); !ok || n != "ML-DSA-65" {
		t.Fatal(n)
	}
	if _, ok := pqSigName("1.2.840.10045.4.3.2"); ok {
		t.Fatal("ECDSA-SHA256 is not post-quantum")
	}
}

func TestRollupPartialAndFlags(t *testing.T) {
	if got := rollup([]Item{{Status: StPartial}}); got != StPartial {
		t.Fatalf("one partial item rolled up to %q", got)
	}
	if got := rollup([]Item{{Status: StReady}, {Status: StNotReady, Flag: true}}); got != StReady {
		t.Fatalf("a flag changed the section status to %q", got)
	}
	if got := rollup([]Item{{Status: StSkipped}}); got != StNA {
		t.Fatalf("all skipped rolled up to %q", got)
	}
}

func TestRefusedByServer(t *testing.T) {
	if !refusedByServer(errors.New("remote error: tls: handshake failure")) {
		t.Fatal("handshake failure is a refusal")
	}
	if refusedByServer(errors.New("remote error: tls: internal error")) || refusedByServer(errors.New("EOF")) {
		t.Fatal("busy servers and dropped connections are not refusals")
	}
}

// The fix list merges the same fix on several hosts, says what each is
// worth, and keeps advice out of it.
func TestPlanActions(t *testing.T) {
	web := func(host string) Item {
		return Item{Target: host + ":443", Status: StReady, Facts: map[string]string{"TLS version": "TLS 1.3", "Old TLS (1.0/1.1)": "Refused", "RSA key exchange (TLS 1.2)": "Refused", "HSTS": "Not set"},
			Fix: []string{"Send a Strict-Transport-Security header so browsers never fall back to plain HTTP."}}
	}
	r := &Report{Domain: "example.com", Sections: []Section{
		{ID: "web", Items: []Item{web("example.com"), web("www.example.com")}},
		{ID: "mail", Items: []Item{
			{Target: "mx.example.com:25", Status: StReady},
			{Target: "Downgrade protection", Status: StNotReady, Flag: true, Fix: []string{"Publish an MTA-STS policy."}},
		}},
		{ID: "subdomains", Items: []Item{{Target: "old.example.com:443", Status: StNotReady, Facts: map[string]string{}, Fix: []string{"Upgrade the TLS library.", "Turn on TLS 1.3 first."}}}},
		{ID: "dns", Items: []Item{{Target: "example.com", Status: StWaiting, Fix: []string{dnssecNoAction}}}},
	}}
	r.Score = ComputeScore(r)
	planActions(r)
	if len(r.Notes) != 1 || r.Notes[0] != dnssecNoAction {
		t.Fatalf("notes = %v", r.Notes)
	}
	kinds := map[string]Action{}
	for _, a := range r.Actions {
		kinds[a.Kind] = a
	}
	if len(r.Actions) != 3 {
		t.Fatalf("want 3 actions (subdomain, MTA-STS, HSTS), got %+v", r.Actions)
	}
	if a := kinds["hsts"]; len(a.Targets) != 2 || a.Points <= 0 {
		t.Fatalf("HSTS action should cover both hosts and be worth points: %+v", a)
	}
	if a := kinds["kexweb"]; !strings.Contains(a.Text, "Turn on TLS 1.3") || a.Points <= 0 {
		t.Fatalf("key exchange fixes for one host should merge: %+v", a)
	}
	if r.Projected == nil || r.Projected.Value != 100 || r.Projected.Fixes != 3 {
		t.Fatalf("projected = %+v", r.Projected)
	}
	if len(kinds["mtasts"].Snippets) != 2 || !strings.Contains(kinds["mtasts"].Snippets[1].Code, "mx: mx.example.com") {
		t.Fatalf("MTA-STS snippets = %+v", kinds["mtasts"].Snippets)
	}
	if len(kinds["hsts"].Snippets) != 5 {
		t.Fatalf("HSTS should have nginx, Caddy, HAProxy, Apache and Go snippets")
	}
}

func TestHistoryAndDrops(t *testing.T) {
	dir := t.TempDir()
	h, err := openHistory(dir)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h.add("example.com", &Report{CheckedAt: t0, Score: Score{Value: 80, Grade: "B"}})
	h.add("example.com", &Report{CheckedAt: t0.Add(time.Minute), Score: Score{Value: 80, Grade: "B"}}) // repeat within an hour
	h.add("example.com", &Report{CheckedAt: t0.Add(48 * time.Hour), Score: Score{Value: 90, Grade: "A"}})
	h2, _ := openHistory(dir)
	if got := h2.get("example.com"); len(got) != 2 || got[1].Score != 90 {
		t.Fatalf("history after reload = %+v", got)
	}
	st := scoreState{"example.com": {Score: 90, Grade: "A", At: t0}}
	drops := scoreDrops(st, []*Report{{Domain: "example.com", Overall: StPartial, Score: Score{Value: 70, Grade: "B"}}}, 5)
	if len(drops) != 1 || !strings.Contains(drops[0], "from 90/100 (A) to 70/100 (B)") || st["example.com"].Score != 70 {
		t.Fatalf("drops = %v, state = %+v", drops, st)
	}
	if d := scoreDrops(st, []*Report{{Domain: "example.com", Overall: StPartial, Score: Score{Value: 68}}}, 5); len(d) != 0 {
		t.Fatalf("a 2-point dip shouldn't alert at -alert-drop 5: %v", d)
	}
}
