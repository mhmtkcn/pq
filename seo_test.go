// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func testSite(t *testing.T) http.Handler {
	t.Helper()
	s, err := newServer(serverConfig{perMin: 4, perHour: 30, targetHourly: 12, targetRate: 40, perVisitor: 2, maxConc: 2, powBits: 18,
		publicURL: "https://pq.example.com/", dataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return s.routes()
}

func fetch(h http.Handler, url string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", url, nil))
	return w
}

// Every listed page has its search tags in every language, and all the text
// in them is translated.
func TestPageHeads(t *testing.T) {
	h := testSite(t)
	ld := regexp.MustCompile(`<script type="application/ld\+json">(.*?)</script>`)
	const base = "https://pq.example.com"
	for _, p := range sitePages {
		english := ""
		for _, lang := range languages {
			url := langURL("", p.path, lang)
			w := fetch(h, url)
			body := w.Body.String()
			if w.Code != http.StatusOK {
				t.Fatalf("%s: %d", url, w.Code)
			}
			for _, want := range []string{`<html lang="` + lang + `">`, `<link rel="canonical" href="` + base + url + `">`,
				`hreflang="x-default" href="` + base + p.path + `">`, `property="og:title"`, `property="og:image" content="` + base + `/og/site.png"`,
				`href="/icon.svg"`, `name="description"`} {
				if strings.Count(body, want) != 1 {
					t.Errorf("%s: %q appears %d times", url, want, strings.Count(body, want))
				}
			}
			if n := strings.Count(body, `<link rel="alternate"`); n != len(languages)+1 {
				t.Errorf("%s: %d language links", url, n)
			}
			m := ld.FindStringSubmatch(body)
			if m == nil || !json.Valid([]byte(m[1])) {
				t.Errorf("%s: no valid structured data", url)
			} else if p.path == "/about.html" && strings.Count(m[1], `"Question"`) != strings.Count(body, "<details>") {
				t.Errorf("%s: structured FAQ doesn't match the page", url)
			}
			title, desc := titleRe.FindString(body), descRe.FindString(body)
			if lang == "en" {
				english = title + desc
			} else if strings.Contains(english, title) || strings.Contains(english, desc) {
				t.Errorf("%s: title or description not translated", url)
			}
		}
	}
	static := loadSite(mustSub(t))
	for page, note := range noScript {
		if body := fetch(h, page).Body.String(); !strings.Contains(body, "<noscript>") {
			t.Errorf("%s: no noscript note", page)
		}
		for _, lang := range languages[1:] {
			if static.tr[lang][note] == "" {
				t.Errorf("%s: noscript note not translated to %s", page, lang)
			}
		}
	}
	// private pages stay out of search
	for _, p := range []string{"/report.html", "/watch.html"} {
		if body := fetch(h, p).Body.String(); !strings.Contains(body, "noindex") || strings.Contains(body, "canonical") {
			t.Errorf("%s: should be noindex, without a canonical link", p)
		}
	}
}

// Links to one result get their own share tags but point search engines at
// the page itself, and nothing from the address is copied unescaped.
func TestResultShareTags(t *testing.T) {
	h := testSite(t)
	body := fetch(h, "/?d=example.com&lang=es").Body.String()
	for _, want := range []string{`og:url" content="https://pq.example.com/?d=example.com"`, `/og/example.com.png"`, `rel="canonical" href="https://pq.example.com/?lang=es"`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if body := fetch(h, `/?d=%22%3E%3Cscript%3Ex&lang=%22%3E%3Cscript%3Ex`).Body.String(); strings.Contains(body, `"><script>x`) {
		t.Error("query copied into the page")
	}
}

func TestCrawlerFiles(t *testing.T) {
	h := testSite(t)
	var sm struct {
		URL []struct {
			Loc string `xml:"loc"`
		} `xml:"url"`
	}
	if err := xml.Unmarshal(fetch(h, "/sitemap.xml").Body.Bytes(), &sm); err != nil || len(sm.URL) != len(sitePages)*len(languages) {
		t.Errorf("sitemap: %d pages, %v", len(sm.URL), err)
	}
	for _, u := range sm.URL {
		if w := fetch(h, strings.TrimPrefix(u.Loc, "https://pq.example.com")); w.Code != http.StatusOK {
			t.Errorf("sitemap lists %s: %d", u.Loc, w.Code)
		}
	}
	if b := fetch(h, "/robots.txt").Body.String(); !strings.Contains(b, "Sitemap: https://pq.example.com/sitemap.xml") {
		t.Errorf("robots.txt: %s", b)
	}
	llms := fetch(h, "/llms.txt")
	if !strings.HasPrefix(llms.Header().Get("Content-Type"), "text/plain") || strings.Contains(llms.Body.String(), projectURL) {
		t.Errorf("llms.txt: %s", llms.Header().Get("Content-Type"))
	}
	for _, p := range sitePages {
		if !strings.Contains(llms.Body.String(), "](https://pq.example.com"+p.path+")") {
			t.Errorf("llms.txt doesn't list %s", p.path)
		}
	}
	for p, ct := range map[string]string{"/icon.svg": "image/svg+xml", "/favicon.ico": "image/x-icon", "/apple-touch-icon.png": "image/png", "/api/version": "application/json", "/og/site.png": "image/png", "/badge/example.com.svg": "image/svg+xml"} {
		if w := fetch(h, p); w.Code != http.StatusOK || w.Header().Get("Content-Type") != ct {
			t.Errorf("%s: %d %s", p, w.Code, w.Header().Get("Content-Type"))
		}
	}
	// a new check asks for the puzzle first
	if w := fetch(h, "/api/check?domain=example.com"); w.Code != http.StatusPreconditionRequired {
		t.Errorf("/api/check: %d", w.Code)
	}
}
