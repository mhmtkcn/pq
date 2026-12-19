// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// site holds the embedded pages in memory. Pages link their scripts and
// styles with ?v=<hash of the whole site>, so browsers keep those for a year
// and still fetch new ones after a deploy; the pages themselves are
// revalidated with an ETag, which costs a round trip but no download.
type site struct {
	files map[string][]byte            // by URL path, e.g. "/style.css"
	tr    map[string]map[string]string // page translations by language
	ver   string
	// scripts are the CSP hashes of every inline script, each after a space
	scripts string
	base    func(*http.Request) string // the address the site is shared from
}

func loadSite(fsys fs.FS) *site {
	s := &site{files: map[string][]byte{}, tr: map[string]map[string]string{}, base: func(*http.Request) string { return projectURL }}
	sum := sha256.New()
	fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		if err == nil {
			s.files["/"+p] = b
			sum.Write([]byte(p))
			sum.Write(b)
		}
		return err
	})
	s.ver = hex.EncodeToString(sum.Sum(nil))[:12]
	for p, b := range s.files {
		if strings.HasSuffix(p, ".html") {
			for _, asset := range []string{"/style.css", "/i18n.js", "/site.js", "/pow.js"} {
				b = bytes.ReplaceAll(b, []byte(`="`+asset+`"`), []byte(`="`+asset+`?v=`+s.ver+`"`))
			}
			s.files[p] = b
		}
	}
	s.scripts = scriptHashes(s.files)
	for _, lang := range languages[1:] {
		m, err := parseLangFile(s.files["/lang/"+lang+".js"])
		if err != nil {
			log.Printf("translations for %s: %v", lang, err)
		}
		s.tr[lang] = m
	}
	return s
}

var inlineScript = regexp.MustCompile(`(?s)<script>(.*?)</script>`)

// scriptHashes lists the inline scripts of all pages the way a
// Content-Security-Policy names them.
func scriptHashes(files map[string][]byte) string {
	var out []string
	for p, b := range files {
		if !strings.HasSuffix(p, ".html") {
			continue
		}
		for _, m := range inlineScript.FindAllSubmatch(b, -1) {
			sum := sha256.Sum256(m[1])
			out = append(out, " 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), "")
}

// pageLang is the page language a request asks for; English by default.
func pageLang(r *http.Request) string {
	if l := r.URL.Query().Get("lang"); slices.Contains(languages, l) {
		return l
	}
	return "en"
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	b, ok := s.files[p]
	h := w.Header()
	switch {
	case p == "/sitemap.xml":
		b = []byte(sitemap(s.base(r)))
	case !ok:
		// People type and share /leaderboard; send them to the page.
		if p := strings.TrimSuffix(p, "/") + ".html"; s.files[p] != nil {
			if r.URL.RawQuery != "" {
				p += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, p, http.StatusMovedPermanently)
			return
		}
		http.NotFound(w, r)
		return
	case strings.HasSuffix(p, ".html"):
		b = []byte(s.render(p, pageLang(r), s.base(r), share{}))
	case strings.HasSuffix(p, ".txt"): // robots.txt and llms.txt
		b = bytes.ReplaceAll(b, []byte(projectURL), []byte(s.base(r)))
	}
	if ct := mime.TypeByExtension(path.Ext(p)); ct != "" {
		h.Set("Content-Type", ct)
	}
	s.serve(w, r, b)
}

// serve sends b so that browsers can keep it, or check cheaply for a change.
func (s *site) serve(w http.ResponseWriter, r *http.Request, b []byte) {
	sum := sha256.Sum256(b)
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:6])+`"`)
	if r.URL.Query().Get("v") == s.ver {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
}
