// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPolicyTransport(t *testing.T) {
	cl := NewChecker(true).policyClient()
	if cl.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("policy redirects must be refused")
	}
	tr := cl.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.TLSClientConfig != nil {
		t.Fatal("expected direct, verified HTTPS")
	}
	_, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1:443")
	if !errors.Is(err, errBlocked) {
		t.Fatalf("guard not applied: %v", err)
	}
}

func TestSTSPolicyCoverage(t *testing.T) {
	good := "version: STSv1\r\nmode: enforce\r\nmx: *.example.org\r\nmax_age: 604800\r\n"
	for _, tc := range []struct {
		code             int
		body, host, want string
	}{
		{200, good, "MAIL.example.org.", "enforce"},
		{200, good, "deep.mail.example.org", "MX coverage incomplete"},
		{200, good, "example.org", "MX coverage incomplete"},
		{200, good + "mx: other.example.net\n", "other.example.net", "enforce"},
		{200, good + "mode: none\n", "mx.example.org", "Invalid policy"},
		{200, "mode: enforce", "mx.example.org", "Invalid policy"},
		{200, strings.Replace(good, "604800", "31557601", 1), "mx.example.org", "Invalid policy"},
		{200, good + strings.Repeat(" ", 65536), "mx.example.org", "Unverified"},
		{302, good, "mx.example.org", "Unverified"},
		{404, good, "mx.example.org", "Unverified"},
	} {
		resp := &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(tc.body)), Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}}}
		if got := policyMode(resp, []string{"mx.example.org", tc.host}); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.host, got, tc.want)
		}
	}
}

func TestSharedTargetLimits(t *testing.T) {
	if baseDomain("x.t.co") != "t.co" || baseDomain("a.site.github.io") != "site.github.io" {
		t.Fatal("public suffix grouping")
	}
	l := newWindowLimiter(1, time.Hour)
	if !l.allowTargets("t.co", Options{NTSHost: "x.t.co", Resolver: "ns.example.org"}) || l.count("t.co") != 1 {
		t.Fatal("deduplication")
	}
	if l.allowTargets("other.net", Options{NTSHost: "time.example.org"}) || l.count("other.net") != 0 {
		t.Fatal("reservation was not atomic")
	}
	if l.allowTargets("other.net", Options{Resolver: "resolver.t.co"}) {
		t.Fatal("resolver ignored")
	}
	d := newDestLimiter(1)
	if !d.allow("2001:db8::1") || d.allow("2001:db8::2") || !d.allow("2001:db8:0:1::2") {
		t.Fatal("IPv6 budget")
	}
}

func TestInvitationQuotas(t *testing.T) {
	s := openWatches(t.TempDir(), nil, "")
	for i := 0; i < watchPerEmail+2; i++ {
		s.List = append(s.List, &Watch{Email: "a@example.org", Token: newToken(), Domain: itoa(i) + ".example.org", Created: time.Now()})
	}
	s.List[0].Created = time.Now().Add(-watchUnconfirm)
	if _, err := s.confirm(s.List[0].Token, nil); err == nil {
		t.Fatal("expired invitation")
	}
	for _, w := range s.List[1 : watchPerEmail+1] {
		if _, err := s.confirm(w.Token, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.confirm(s.List[watchPerEmail+1].Token, nil); err == nil {
		t.Fatal("active limit ignored")
	}
	if err := s.request("a@example.org", s.List[1].Domain, "en"); err != nil {
		t.Fatal("duplicate disclosure")
	}
}

func TestInvitationBudgetRecoversBeforeTokenExpiry(t *testing.T) {
	now := time.Now()
	s := &watchStore{}
	for i := 0; i < watchInvitesHourly; i++ {
		email := "other@example.org"
		if i < watchInvitesPerEmail {
			email = "one@example.org"
		}
		s.List = append(s.List, &Watch{Email: email, Domain: itoa(i) + ".example.org", Created: now})
		if i+1 == watchInvitesPerEmail && s.canInvite("one@example.org", "new.example.org", now) {
			t.Fatal("recipient limit")
		}
	}
	if s.canInvite("new@example.org", "new.example.org", now) {
		t.Fatal("global budget")
	}
	if !s.canInvite("one@example.org", "new.example.org", now.Add(time.Hour)) {
		t.Fatal("pending tokens kept the recipient locked out")
	}
	if s.canInvite("one@example.org", "0.example.org", now.Add(time.Hour)) {
		t.Fatal("sent duplicate")
	}
}

func TestReservedNamesRejected(t *testing.T) {
	for _, d := range []string{"internal.local", "printer.lan", "app.internal", "x.test", "foo.onion", "router.home.arpa", "a.localhost", "site.example"} {
		if got, ok := normalizeDomain(d); ok {
			t.Errorf("normalizeDomain(%q) = %q, want rejected", d, got)
		}
	}
	for _, d := range []string{"example.com", "local.gov", "test.com.br", "internal.org", "home.co.uk"} {
		if _, ok := normalizeDomain(d); !ok {
			t.Errorf("normalizeDomain(%q) rejected, want accepted", d)
		}
	}
}
