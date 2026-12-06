// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
	"time"
)

func TestBenchmark(t *testing.T) {
	lb := &Leaderboard{}
	for _, s := range []int{10, 20, 30, 40, 50, 60, 70, 80, 90, 100} {
		lb.Entries = append(lb.Entries, LeaderEntry{Score: s})
	}
	b := benchmark(lb, 75)
	if b.Percentile != 70 || b.Median != 60 || b.TopQuarter != 80 || b.Sites != 10 {
		t.Fatalf("got %+v", b)
	}
	if b := benchmark(lb, 50); b.Percentile != 45 { // ties count half
		t.Fatalf("tie: got %d", b.Percentile)
	}
}

func TestExecSummaryRisk(t *testing.T) {
	r := &Report{Score: Score{Value: 40}, Sections: []Section{{ID: "web", Counted: true, Items: []Item{{Status: StNotReady}}}}}
	if e := execSummary(r); e.Risk != "critical" || len(e.Impact) == 0 {
		t.Fatalf("got %+v", e)
	}
	r = &Report{Score: Score{Value: 97}, Sections: []Section{{ID: "web", Counted: true, Items: []Item{{Status: StReady}}}}}
	if e := execSummary(r); e.Risk != "low" || len(e.Good) == 0 {
		t.Fatalf("got %+v", e)
	}
}

func TestSuppliers(t *testing.T) {
	r := &Report{Sections: []Section{
		{ID: "web", Items: []Item{{Target: "example.com", Status: StReady, Facts: map[string]string{"TLS handled by": "Cloudflare"}}}},
		{ID: "mail", Items: []Item{{Target: "aspmx.l.google.com", Status: StReady, Facts: map[string]string{"Provider": "Google Workspace"}}}},
		{ID: "thirdparty", Items: []Item{{Target: "www.googletagmanager.com", Status: StNotReady}, {Target: "fonts.gstatic.com", Status: StReady}}},
		{ID: "dns", Items: []Item{{Status: StWaiting, Facts: map[string]string{"Name servers": "ns1.domaincontrol.com, ns2.domaincontrol.com"}}}},
	}}
	ss := suppliers(r)
	got := map[string]string{}
	for _, s := range ss {
		got[s.Name+"/"+s.Role] = s.Status
	}
	if got["Google/Loaded by your homepage"] != StNotReady || got["GoDaddy/DNS hosting"] != "unknown" || got["Cloudflare/CDN / TLS for your website"] != StReady {
		t.Fatalf("got %v", got)
	}
	if ss[0].Status != StNotReady {
		t.Fatalf("worst first: %+v", ss[0])
	}
}

func TestOwnerEffortVendor(t *testing.T) {
	r := &Report{Sections: []Section{{ID: "mail", Items: []Item{{Facts: map[string]string{"Provider": "Microsoft 365"}}}}}}
	o, _ := ownerEffort(Action{Kind: "kexmail", Targets: []ActionTarget{{Section: "mail", Index: 0}}}, r)
	if o != "Vendor: Microsoft 365" {
		t.Fatal(o)
	}
}

func TestWatchFlow(t *testing.T) {
	s := &watchStore{path: t.TempDir() + "/w.json", public: "https://pq.example", mailer: &Mailer{}}
	w := &Watch{Email: "a@b.c", Domain: "example.com", Token: newToken(), Created: time.Now()}
	s.List = []*Watch{w}
	if len(s.due(time.Now())) != 0 {
		t.Fatal("unconfirmed watch is due")
	}
	base := &Report{Domain: "example.com", Overall: StPartial, Score: Score{Value: 80, Grade: "B"}, CheckedAt: time.Now().Add(-8 * 24 * time.Hour)}
	if _, err := s.confirm(w.Token, base); err != nil {
		t.Fatal(err)
	}
	if len(s.due(time.Now())["example.com"]) != 1 {
		t.Fatal("confirmed watch not due after a week")
	}
	small := &Report{Domain: "example.com", Overall: StPartial, Score: Score{Value: 81, Grade: "B"}}
	if subj, _ := changeMail(w, small, s.public); subj != "" {
		t.Fatal("wrote about a 1-point change")
	}
	big := &Report{Domain: "example.com", Overall: StReady, Score: Score{Value: 92, Grade: "A"}}
	subj, body := changeMail(w, big, s.public)
	if !strings.Contains(subj, "rose from 80 to 92") || !strings.Contains(body, "watch.html?stop="+w.Token) {
		t.Fatalf("%q\n%s", subj, body)
	}
	if _, err := s.stop(w.Token); err != nil || len(s.List) != 0 {
		t.Fatal("stop failed")
	}
	if _, err := s.stop(w.Token); err == nil {
		t.Fatal("stopped twice")
	}
}

func TestMailerHeaderInjection(t *testing.T) {
	m := &Mailer{Host: "127.0.0.1:1", From: "x@y.z"}
	if err := m.send("a@b.c\r\nBcc: evil@x", "s", "b", ""); err == nil || err.Error() != "bad header" {
		t.Fatal(err)
	}
	if mimeWord("Größe") == "Größe" || mimeWord("plain") != "plain" {
		t.Fatal("mimeWord")
	}
}
