// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func mustSub(t *testing.T) fs.FS {
	t.Helper()
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

func langFile(t *testing.T, lang string) map[string]string {
	t.Helper()
	b, err := fs.ReadFile(webFS, "web/lang/"+lang+".js")
	if err != nil {
		t.Fatal(err)
	}
	m, err := parseLangFile(b)
	if err != nil {
		t.Fatalf("%s.js: %v", lang, err)
	}
	return m
}

// Every page language has the same English keys, a translation for each,
// and the same {name} placeholders and tags as the English.
func TestLanguageFiles(t *testing.T) {
	marks := regexp.MustCompile(`\{\w+\}|</?[a-z]+`)
	sorted := func(s string) string { m := marks.FindAllString(s, -1); sort.Strings(m); return strings.Join(m, " ") }
	base := langFile(t, "pt")
	for _, lang := range languages[1:] {
		m := langFile(t, lang)
		if len(m) != len(base) {
			t.Errorf("%s has %d entries, pt has %d", lang, len(m), len(base))
		}
		for en, x := range m {
			if _, ok := base[en]; !ok {
				t.Errorf("%s: %q is not in pt", lang, en)
			}
			if x == "" || sorted(x) != sorted(en) {
				t.Errorf("%s: %q -> %q: placeholders or tags differ", lang, en, x)
			}
		}
	}
}

// Every piece of text on the pages has a translation, so changing the
// English without updating web/lang fails here instead of leaving English
// on the other language versions.
func TestPagesTranslated(t *testing.T) {
	have := langFile(t, "pt")
	norm := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	code := regexp.MustCompile(`(?s)<script\b.*?</script>|<style\b.*?</style>|<svg\b.*?</svg>`)
	word := regexp.MustCompile(`[a-z]{3}`)
	domain := regexp.MustCompile(`^[a-z.]+\.com$`) // example buttons
	call := regexp.MustCompile(`[^\w.$]t\("((?:[^"\\]|\\.)*)"`)
	label := regexp.MustCompile(`aria-label="([^"$]*)"`)
	for p, b := range loadSite(mustSub(t)).files {
		if !strings.HasSuffix(p, ".html") {
			continue
		}
		for _, m := range call.FindAllStringSubmatch(string(b), -1) {
			var s string
			if json.Unmarshal([]byte(`"`+m[1]+`"`), &s) == nil && have[norm(s)] == "" {
				t.Errorf("%s: script text %q is not translated", p, s)
			}
		}
		page := string(b[strings.Index(string(b), "<body"):])
		page = code.ReplaceAllString(page, "")
		for _, m := range label.FindAllStringSubmatch(page, -1) {
			if have[norm(m[1])] == "" {
				t.Errorf("%s: label %q is not translated", p, m[1])
			}
		}
		for _, tag := range strings.Fields("h1 h2 h3 p li dt dd summary td th button span a") {
			for _, m := range regexp.MustCompile(`(?s)<`+tag+`(?:\s[^>]*)?>(.*?)</`+tag+`>`).FindAllStringSubmatch(page, -1) {
				if have[norm(m[1])] != "" { // translated whole, links inside included
					page = strings.Replace(page, m[0], "", 1)
					continue
				}
				for _, part := range tagRe.Split(m[1], -1) {
					if part = norm(part); word.MatchString(part) && !domain.MatchString(part) && !names[part] && have[part] == "" {
						t.Errorf("%s: %q is not translated", p, part)
					}
				}
			}
		}
	}
}

// names are the same in every language.
var names = map[string]bool{"PQ Ready": true, "Mehmet Akcin": true, "Apache 2.0": true, "GitHub": true, "Tranco": true}

// Pages link versioned assets that browsers may keep; pages themselves are
// revalidated.
func TestSiteCaching(t *testing.T) {
	s := loadSite(mustSub(t))
	get := func(url, etag string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", url, nil)
		if etag != "" {
			r.Header.Set("If-None-Match", etag)
		}
		s.ServeHTTP(w, r)
		return w
	}
	page := get("/about.html", "")
	if !strings.Contains(page.Body.String(), `/i18n.js?v=`+s.ver+`"`) || page.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("page: assets not versioned or wrong caching (%q)", page.Header().Get("Cache-Control"))
	}
	if w := get("/about.html", page.Header().Get("ETag")); w.Code != http.StatusNotModified {
		t.Errorf("revalidation: got %d, want 304", w.Code)
	}
	if w := get("/lang/tr.js?v="+s.ver, ""); !strings.Contains(w.Header().Get("Cache-Control"), "immutable") || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Errorf("asset headers: %v", w.Header())
	}
	if w := get("/nope.js", ""); w.Code != http.StatusNotFound {
		t.Errorf("missing file: got %d", w.Code)
	}
}

// A shared result comes back exactly as saved, under a stable id.
func TestSnapshots(t *testing.T) {
	s := openSnapshots(t.TempDir())
	rep := &Report{Domain: "example.com", Headline: "h", Options: Options{Subdomains: true},
		Sections: []Section{{ID: "web", Items: []Item{{Target: "example.com:443", Facts: map[string]string{"k": "v"}}}}}}
	rep.Score.Value = 77
	id, err := s.save("example.com|k", rep)
	if err != nil || !snapshotID.MatchString(id) {
		t.Fatal(id, err)
	}
	if id2, _ := s.save("example.com|k", rep); id2 != id || s.n != 1 {
		t.Errorf("saving twice: %s then %s, %d files", id, id2, s.n)
	}
	got := s.load(id)
	if got == nil || got.Domain != "example.com" || got.Score.Value != 77 || !got.Options.Subdomains || got.Sections[0].Items[0].Facts["k"] != "v" {
		t.Errorf("round trip: %+v", got)
	}
	if s.load("../../etc/passwd") != nil || s.load("0000000000000000") != nil {
		t.Error("unknown ids must load nothing")
	}
}
