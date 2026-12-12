// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"
)

func certWithKey(t *testing.T, name string, curve elliptic.Curve) *x509.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &x509.Certificate{Subject: pkix.Name{CommonName: name}, PublicKey: &k.PublicKey, PublicKeyAlgorithm: x509.ECDSA,
		NotBefore: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 30, 0, 0, 0, 0, time.UTC)}
}

// Chrome and Edge stop trusting chains with a P-256 CA key on 15 March 2027.
// The site's own P-256 key is fine; a P-256 intermediate or root is not.
func TestP256CADistrust(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	leaf := certWithKey(t, "example.com", elliptic.P256())

	ok := Item{Facts: map[string]string{}}
	chainFacts(&ok, []*x509.Certificate{leaf, certWithKey(t, "E7", elliptic.P384()), certWithKey(t, "Root X2", elliptic.P384())}, now, true)
	if !strings.HasPrefix(ok.Facts[factP256CA], "No P-256 CA observed") {
		t.Errorf("P-256 leaf under P-384 CAs: %q", ok.Facts[factP256CA])
	}
	for _, f := range ok.Fix {
		if strings.HasPrefix(f, fixP256CA) {
			t.Errorf("unexpected fix: %s", f)
		}
	}

	bad := Item{Target: "example.com:443", Status: StReady, Facts: map[string]string{}}
	chainFacts(&bad, []*x509.Certificate{leaf, certWithKey(t, "WE1", elliptic.P256()), certWithKey(t, "Root R4", elliptic.P384())}, now, true)
	if f := bad.Facts[factP256CA]; !strings.Contains(f, "P-256 CA observed: WE1") || !strings.Contains(f, "in 97 days") {
		t.Errorf("fact = %q", f)
	}
	if len(bad.Fix) == 0 || fixKind("web", bad, bad.Fix[len(bad.Fix)-1]) != "certp256" {
		t.Fatalf("fix not recognised: %v", bad.Fix)
	}

	mail := Item{Facts: map[string]string{}}
	chainFacts(&mail, []*x509.Certificate{leaf, certWithKey(t, "WE1", elliptic.P256())}, now, false)
	if _, set := mail.Facts[factP256CA]; set || len(mail.Fix) > 0 {
		t.Errorf("a mail server's chain is not a browser matter: %v %v", mail.Facts, mail.Fix)
	}

	// It leads the action list although it is worth no points, and shows
	// up as the first deadline, in the reader's language.
	kex := Item{Target: "old.example.com:443", Status: StNotReady, Facts: map[string]string{}, Fix: []string{"Enable X25519MLKEM768 on the server."}}
	r := &Report{Domain: "example.com", Sections: []Section{{ID: "web", Counted: true, Items: []Item{kex, bad}}}}
	r.Score = ComputeScore(r)
	planActions(r)
	if len(r.Actions) < 2 || r.Actions[0].Kind != "certp256" || r.Actions[0].Title == "" {
		t.Fatalf("actions = %+v", r.Actions)
	}
	dl := buildDeadlines(r, now)
	if len(dl) == 0 || dl[0].ID != "p256ca" || !strings.Contains(dl[0].Finding, "example.com") {
		t.Fatalf("deadlines[0] = %+v", dl[0])
	}
	for _, lang := range languages[1:] {
		if got := T(lang, dl[0].Finding); got == dl[0].Finding || !strings.Contains(got, "example.com") {
			t.Errorf("%s: finding not translated: %q", lang, got)
		}
		if got := T(lang, r.Actions[0].Title); got == r.Actions[0].Title {
			t.Errorf("%s: title not translated", lang)
		}
	}
}

// A watcher hears once about the Chrome and Edge date, even when the score
// hasn't moved, and the leaderboard records it.
func TestP256MailAndLeaderboard(t *testing.T) {
	risk := Deadline{ID: "p256ca", Status: "risk", Finding: "The certificate on example.com was issued through a certificate authority with a P-256 key. From 15 March 2027, Chrome and Edge plan to show visitors a full-page warning instead of the site."}
	r := &Report{Domain: "example.com", Overall: StReady, Score: Score{Value: 80, Grade: "B"}, Deadlines: []Deadline{risk}}
	w := &Watch{Email: "a@example.com", Domain: "example.com", Token: "tok", LastCheck: time.Now().Add(-8 * 24 * time.Hour), LastScore: 80, LastGrade: "B"}
	for _, lang := range languages {
		w.Lang = lang
		subj, body := changeMail(w, r, "https://x")
		if !strings.Contains(subj, "example.com") || !strings.Contains(subj, "2027") || !strings.Contains(body, "P-256") || strings.Contains(subj+body, "%!") {
			t.Errorf("%s: %q\n%s", lang, subj, body)
		}
		if lang != "en" && strings.Contains(body, "was issued through") {
			t.Errorf("%s: warning not translated:\n%s", lang, body)
		}
	}
	w.P256Warned = true
	if subj, _ := changeMail(w, r, "https://x"); subj != "" {
		t.Errorf("warned twice: %q", subj)
	}
	clean := &Report{Domain: "example.com", Overall: StReady, Score: Score{Value: 80, Grade: "B"}}
	w.P256Warned = false
	if subj, _ := changeMail(w, clean, "https://x"); subj != "" {
		t.Errorf("unaffected site got mail: %q", subj)
	}

	lb := &Leaderboard{Overall: map[string]int{}, Grades: map[string]int{}}
	lb.count(summarize(1, r))
	lb.count(summarize(2, clean))
	if lb.P256CA != 1 {
		t.Errorf("leaderboard counted %d affected sites, want 1", lb.P256CA)
	}
}
