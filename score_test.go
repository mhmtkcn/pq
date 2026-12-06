// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func webItem(st string, facts map[string]string) Item {
	return Item{Target: "x:443", Status: st, Facts: facts}
}

var goodTLS = map[string]string{"TLS version": "TLS 1.3", "Old TLS (1.0/1.1)": "Refused", "RSA key exchange (TLS 1.2)": "Refused", "HSTS": "max-age=31536000"}
var badTLS = map[string]string{"TLS version": "TLS 1.2", "Old TLS (1.0/1.1)": "Accepted", "RSA key exchange (TLS 1.2)": "Accepted (TLS_RSA_WITH_AES_128_GCM_SHA256): no forward secrecy", "HSTS": "Not set"}

func TestScorePerfect(t *testing.T) {
	r := &Report{Sections: []Section{
		{ID: "web", Items: []Item{webItem(StReady, goodTLS), webItem(StReady, goodTLS)}},
		{ID: "mail", Items: []Item{{Target: "mx:25", Status: StReady}, {Target: "Downgrade protection", Status: StReady}}},
		{ID: "dns", Items: []Item{{Status: StWaiting}}},
	}}
	sc := ComputeScore(r)
	if sc.Value != 100 || sc.Grade != "A+" {
		t.Fatalf("perfect domain scored %d %s: %+v", sc.Value, sc.Grade, sc.Breakdown)
	}
}

func TestScoreNothing(t *testing.T) {
	r := &Report{Sections: []Section{
		{ID: "web", Items: []Item{webItem(StNotReady, badTLS)}},
		{ID: "mail", Items: []Item{{Target: "mx:25", Status: StNotReady}, {Target: "Downgrade protection", Status: StNotReady}}},
		{ID: "dns", Items: []Item{{Status: StNotReady}}},
	}}
	if sc := ComputeScore(r); sc.Value != 0 || sc.Grade != "F" {
		t.Fatalf("worst domain scored %d %s", sc.Value, sc.Grade)
	}
}

// Missing services are left out rather than counted as failures, and
// partial support earns half.
func TestScoreScalesAndPartial(t *testing.T) {
	r := &Report{Sections: []Section{
		{ID: "web", Items: []Item{webItem(StPartial, goodTLS)}},
		{ID: "mail", Status: StNA, Items: []Item{{Target: "x", Status: StNA}}},
		{ID: "dns", Items: []Item{{Status: StError}}},
	}}
	sc := ComputeScore(r)
	// web 17.5/35 + tls 15/15 = 32.5/50
	if sc.Value != 65 || len(sc.Breakdown) != 2 {
		t.Fatalf("got %d with %+v", sc.Value, sc.Breakdown)
	}
}

func TestDNSSECAdviceIsNotAWeakness(t *testing.T) {
	if dnssecWeak([]string{dnssecNoAction}) {
		t.Fatal("the standing advice alone should not cost points")
	}
	if !dnssecWeak([]string{"Set NSEC3 iterations to 0", dnssecNoAction}) {
		t.Fatal("a real fix should count as a weakness")
	}
}
