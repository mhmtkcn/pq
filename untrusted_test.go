// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A tested server chooses its Server header, SSH banner and certificate
// names. Escape sequences in them must not reach a terminal or a CI log.
func TestControlCharactersRemoved(t *testing.T) {
	secs := []Section{{ID: "ssh", Items: []Item{{Target: "x.test:22", Summary: "a\x1b[2Jb",
		Facts: map[string]string{"Server": "nginx\x1b]0;owned\x07 \u202egnp.exe\u009b31m", "Lines": "one\r\ntwo"}, Fix: []string{"c\x1b[31md"}}}}}
	clipSections(secs)
	var b bytes.Buffer
	writeText(&b, &Report{Domain: "x.test", Sections: secs})
	for _, bad := range []string{"\x1b", "\x07", "\r", "\u202e", "\u009b"} {
		if strings.Contains(b.String(), bad) {
			t.Errorf("%q reached the output", bad)
		}
	}
	if got := secs[0].Items[0].Facts["Lines"]; got != "one two" {
		t.Errorf("line break: %q", got)
	}
	if got := cleanText("Größe ← 日本 ✓"); got != "Größe ← 日本 ✓" {
		t.Errorf("ordinary text changed: %q", got)
	}
}

// The same values must not add links, images or HTML to a markdown report.
func TestMarkdownFactsAreText(t *testing.T) {
	var b bytes.Buffer
	writeMarkdown(&b, []*Report{{Domain: "x.test", Sections: []Section{{ID: "web", Items: []Item{{Target: "x.test:443",
		Fix:   []string{"Replace <img src=x> ![a](https://evil.test) with `code`"},
		Facts: map[string]string{"Server": `<img src=x> ![a](https://evil.test) [log in](https://evil.test)`}}}}}}})
	for _, bad := range []string{"<img", "![a](", "[log in]("} {
		if strings.Contains(b.String(), bad) {
			t.Errorf("%q is live markdown", bad)
		}
	}
}

// DNS and Alt-Svc are written by whoever owns the tested domain, so they
// can't pick any port they like for the checker to knock on.
func TestPortsFromUntrustedRecords(t *testing.T) {
	for port, want := range map[uint16]bool{993: true, 995: true, 465: true, 587: true, 22: false, 6379: false, 3306: false} {
		if mailClientPort(port) != want {
			t.Errorf("SRV port %d: allowed = %v", port, !want)
		}
	}
	for port, want := range map[string]bool{"443": true, "8443": true, "53": false, "123": false, "0": false, "-1": false, "70000": false, "+443": false} {
		if _, ok := h3Port(&httpInfo{altSvc: `h3=":` + port + `"`}); ok != want {
			t.Errorf("Alt-Svc port %s: allowed = %v", port, ok)
		}
	}
}

// Entries that haven't expired must not pile up without limit: a share image
// is cached per Host header, which a client can vary at will.
func TestMemoIsBounded(t *testing.T) {
	m := newMemo()
	m.max = 50
	for i := range 500 {
		m.put(fmt.Sprint(i), i, time.Hour, 0)
	}
	if len(m.m) > 50 {
		t.Fatalf("%d entries, limit 50", len(m.m))
	}
	if _, _, ok := m.get("499"); !ok {
		t.Fatal("the newest entry was dropped")
	}
}
