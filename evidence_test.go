// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

func TestUnverifiedIsNotRefusal(t *testing.T) {
	for _, err := range []error{context.DeadlineExceeded, errTargetBusy, errBlocked, context.Canceled, errors.New("EOF")} {
		if handshakeFinding(err) != "Unverified" {
			t.Fatalf("counted %v as refusal", err)
		}
	}
	if handshakeFinding(errors.New("remote error: tls: protocol version")) != "Refused" || handshakeFinding(nil) != "Accepted" {
		t.Fatal("lost definite outcomes")
	}
	for _, key := range []string{"Old TLS (1.0/1.1)", "RSA key exchange (TLS 1.2)", "HSTS"} {
		facts := maps.Clone(goodTLS)
		facts[key] = "Unverified"
		r := &Report{Sections: []Section{{ID: "web", Counted: true, Items: []Item{webItem(StReady, facts)}}}}
		r.Score = ComputeScore(r)
		if r.Score.WebUnknown != 1 || r.Score.WebChecks != 5 || r.Score.Value == 100 || r.Score.Grade != "Incomplete" || r.cacheable() {
			t.Fatalf("%s: %+v", key, r.Score)
		}
	}
	if hstsEnabled("max-age=0") || hstsEnabled("includeSubDomains") || hstsEnabled("max-age=123; max-age=0") || !hstsEnabled("MAX-AGE=3600; includeSubDomains") {
		t.Fatal("unexpected HSTS interpretation")
	}
}

func TestInconclusiveWebNeverGetsLetterGrade(t *testing.T) {
	r := &Report{Sections: []Section{
		{ID: "web", Counted: true, Items: []Item{webItem(StError, nil), webItem(StError, nil)}},
		{ID: "mail", Counted: true, Items: []Item{{Status: StReady}}},
	}}
	r.Score = ComputeScore(r)
	if !r.Score.Incomplete || r.Score.Grade != "Incomplete" || r.Score.WebUnknown != 10 || r.cacheable() || execSummary(r).Risk != "unknown" {
		t.Fatalf("grade on missing evidence: %+v", r.Score)
	}
}

func TestHybridEvidenceAndCache(t *testing.T) {
	p := tlsProbe{classic: &tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}, pqErr: context.DeadlineExceeded}
	if p.cacheable() || tlsItem("x", "x", p).Status != StError {
		t.Fatal("timeout reported as classical")
	}
	p.classic.CurveID = tls.X25519MLKEM768
	if !p.supported() || tlsItem("x", "x", p).Status != StReady {
		t.Fatal("lost successful negotiation")
	}
	p = tlsProbe{pq: true, classErr: context.DeadlineExceeded}
	if p.cacheable() || tlsItem("x", "x", p).Status != StPartial {
		t.Fatal("unverified preference")
	}
}

func TestSampleIsNotCompliance(t *testing.T) {
	f := maps.Clone(goodTLS)
	f["CNSA 2.0 (ML-KEM-1024)"] = "Accepted: SecP384r1MLKEM1024 (hybrid)"
	for _, r := range []*Report{{}, {Sections: []Section{{ID: "web", Counted: true, Items: []Item{webItem(StReady, f)}}}}} {
		for _, c := range compliance(r) {
			if c.Status == "ok" {
				t.Fatalf("attested %s", c.Framework)
			}
		}
		for _, d := range buildDeadlines(r, time.Now()) {
			if d.ID == "cnsa" && d.Status == "ok" {
				t.Fatal("acceptance is not preference")
			}
		}
	}
}

func TestAlternateLocalPaths(t *testing.T) {
	leaf := certWithKey(t, "example.com", elliptic.P256())
	it := Item{Facts: map[string]string{}}
	browserChainFacts(&it, [][]*x509.Certificate{{leaf, certWithKey(t, "Root A", elliptic.P384())}, {leaf, certWithKey(t, "Root B", elliptic.P256())}}, time.Now())
	if !strings.Contains(it.Facts[factP256CA], "1 of 2") || !strings.Contains(it.Facts[factP256CA], "Root B") {
		t.Fatal(it.Facts)
	}
}

func TestOverlappingCrypto(t *testing.T) {
	data := map[uint64][]byte{0: []byte("abcd"), 2: []byte("cdef"), 6: []byte("ghi"), 9: nil}
	if string(assemble(data)) != "abcdefghi" {
		t.Fatal("overlap lost")
	}
	data[2] = []byte("xxef")
	if assemble(data) != nil {
		t.Fatal("accepted conflicting data")
	}
	delete(data, 2)
	if string(assemble(data)) != "abcd" {
		t.Fatal("jumped over gap")
	}
}

func TestTLSAPublication(t *testing.T) {
	r := rrResult{validated: true, records: []rr{{typ: 52, data: append([]byte{3, 1, 1}, make([]byte, 32)...)}}}
	if !tlsaPublished(r) {
		t.Fatal("missed validated record")
	}
	r.validated = false
	if tlsaPublished(r) {
		t.Fatal("unvalidated record")
	}
	r.validated = true
	r.records[0].data = []byte{3, 1, 1}
	if tlsaPublished(r) {
		t.Fatal("empty association")
	}
}
