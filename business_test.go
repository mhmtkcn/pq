// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestBenchmark(t *testing.T) {
	lb := &Leaderboard{}
	for _, s := range []int{10, 20, 30, 40, 50, 60, 70, 80, 90, 100} {
		lb.Entries = append(lb.Entries, LeaderEntry{Score: s})
	}
	b := benchmark(lb, 75, "", "")
	if b.Percentile != 70 || b.Median != 60 || b.TopQuarter != 80 || b.Sites != 10 {
		t.Fatalf("got %+v", b)
	}
	if b := benchmark(lb, 50, "", ""); b.Percentile != 45 { // ties count half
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
	w.Lang = "tr"
	if subj, body := changeMail(w, big, s.public); !strings.Contains(subj, "yükseldi (80 → 92)") || !strings.Contains(body, "&lang=tr") {
		t.Fatalf("Turkish mail: %q\n%s", subj, body)
	}
	// every language fills every value: no leftover or missing format verbs
	for _, lang := range languages {
		w.Lang = lang
		subj, body := changeMail(w, big, s.public)
		m, _ := mailIn(lang)
		all := subj + body + fmt.Sprintf(m.confirmSubject, "example.com") + fmt.Sprintf(m.confirmBody, "example.com", "https://x/confirm", "https://x")
		if strings.Contains(all, "%!") || strings.Count(all, "example.com") < 4 {
			t.Errorf("%s: %s", lang, all)
		}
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

func TestClassifySector(t *testing.T) {
	cases := []struct{ d, title, desc, want string }{
		{"irs.gov", "", "", "government"},
		{"mit.edu", "", "", "education"},
		{"paypal.com", "", "", "finance"},
		{"acmebank.example", "Acme Bank | Personal banking, credit cards and mortgages", "", "finance"},
		{"shoes.example", "Running shoes – free shipping", "Shop the latest deals in our store", "retail"},
		{"dailynews.example", "Daily News: breaking news and video", "", "media"},
		{"cityhospital.example", "City Hospital", "Patient care, clinics and medical records", "healthcare"},
		{"devtool.example", "Devtool — the API platform for developers", "", "technology"},
		{"nothing.example", "Welcome", "", "other"},
	}
	for _, c := range cases {
		if got := classifySector(c.d, c.title, c.desc); got != c.want {
			t.Errorf("%s: got %s, want %s", c.d, got, c.want)
		}
	}
	ti, de := homepageText(`<html><head><title> Acme &amp; Co </title><meta content="Banking for you" name="description"></head>`)
	if ti != "Acme & Co" || de != "Banking for you" {
		t.Fatalf("%q %q", ti, de)
	}
}

func TestSectorBenchmark(t *testing.T) {
	lb := &Leaderboard{}
	for i := 0; i < 10; i++ {
		lb.Entries = append(lb.Entries, LeaderEntry{Score: 50 + i, Sector: "finance", Web: StReady})
		lb.Entries = append(lb.Entries, LeaderEntry{Score: 90 + i%5, Sector: "media"})
	}
	b := benchmark(lb, 60, "finance", "")
	if b.Sector != "finance" || b.Sites != 10 || b.Percentile != 100 || b.WebPQ != 100 || len(b.Sectors) != 2 {
		t.Fatalf("%+v", b)
	}
	if b := benchmark(lb, 60, "insurance", ""); b.Sector != "" || b.Sites != 20 {
		t.Fatalf("fallback: %+v", b)
	}
}

func TestRegionBenchmark(t *testing.T) {
	lb := &Leaderboard{}
	for i := 0; i < 10; i++ {
		lb.Entries = append(lb.Entries, LeaderEntry{Score: 40 + i, Country: "BR", Sector: "finance"})
		lb.Entries = append(lb.Entries, LeaderEntry{Score: 90, Country: "", Sector: "finance"})
	}
	b := benchmark(lb, 50, "finance", "br")
	if b.Region != "BR" || b.Sites != 10 || b.Percentile != 100 || b.Sector != "finance" {
		t.Fatalf("%+v", b)
	}
	if b := benchmark(lb, 50, "", "LATAM"); b.RegionName != "Latin America" || b.Sites != 10 {
		t.Fatalf("%+v", b)
	}
	// a country with too few sites falls back to its region, then to everyone
	if b := benchmark(lb, 50, "", "MX"); b.Region != "LATAM" || b.Sites != 10 {
		t.Fatalf("fallback to region %+v", b)
	}
	if b := benchmark(lb, 50, "", "JP"); b.Region != "" || b.Sites != 20 {
		t.Fatalf("fallback to all %+v", b)
	}
	for d, want := range map[string]string{"itau.com.br": "BR", "lacnic.net": "UY", "bbc.co.uk": "GB", "nasa.gov": "US", "bund.de": "DE", "chase.com": "US", "example.com": ""} {
		if got := countryOf(d); got != want {
			t.Errorf("countryOf(%s) = %q, want %q", d, got, want)
		}
	}
}

// The leaderboard lists each business once.
func TestOneBusiness(t *testing.T) {
	popular := []string{"google.com", "cloudflare.net", "cloudflare.com", "google.de", "cloudflare-dns.com", "googleusercontent.com",
		"service-now.com", "washingtonpost.com", "washington.edu", "nic.ru", "irs.gov", "cdc.gov", "office.com", "office365.com"}
	picked := []string{"hsbc.co.uk", "hsbc.com", "nic.br", "service.gov.uk", "ecb.europa.eu", "ec.europa.eu", "gov.uk", "gov.br"}
	dup := oneBusiness(popular, picked)
	want := map[string]string{"cloudflare.net": "cloudflare.com", "google.de": "google.com", "cloudflare-dns.com": "cloudflare.com",
		"googleusercontent.com": "google.com", "hsbc.co.uk": "hsbc.com", "office365.com": "office.com"}
	for d, o := range want {
		if dup[d] != o {
			t.Errorf("%s stands under %q, want %q", d, dup[d], o)
		}
	}
	if len(dup) != len(want) {
		t.Errorf("merged too much: %v", dup)
	}
}
