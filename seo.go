// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"strings"
)

// Search engines, link previews and AI crawlers read pages as served, often
// without running scripts. So the server fills in what they need at the
// <!--head--> mark of every page: canonical and language links, share tags,
// icons and structured data, with the title and description in the language
// asked for by ?lang=. Titles, descriptions and the FAQ are read from the
// pages themselves, so there is one copy of each.

// projectURL is the address written in robots.txt and llms.txt; a copy of
// the checker served elsewhere gets its own address there instead.
const projectURL = "https://pq.akcin.net"

// sitePages are the pages search engines should list, in sitemap order.
var sitePages = []struct{ file, path, freq string }{
	{"/index.html", "/", "weekly"},
	{"/why.html", "/why.html", "monthly"},
	{"/about.html", "/about.html", "monthly"},
	{"/leaderboard.html", "/leaderboard.html", "weekly"},
	{"/compare.html", "/compare.html", "monthly"},
}

// ogLocales are the share-tag names of the page languages.
var ogLocales = map[string]string{"en": "en_US", "pt": "pt_BR", "es": "es_LA", "tr": "tr_TR", "fr": "fr_FR"}

// noScript is what a page that needs JavaScript says without it.
var noScript = map[string]string{
	"/index.html":       "The checker runs in your browser and needs JavaScript. Without it you can still read why post-quantum encryption matters and how the score works, or run the open-source command-line version.",
	"/compare.html":     "Comparing companies needs JavaScript. You can still read how the score works.",
	"/leaderboard.html": "The leaderboard table needs JavaScript. You can still read how the score works.",
	"/report.html":      "This report needs JavaScript.",
	"/watch.html":       "Confirming or stopping the emails needs JavaScript.",
}

var (
	titleRe = regexp.MustCompile(`<title>([^<]*)</title>`)
	descRe  = regexp.MustCompile(`<meta name="description" content="([^"]*)">`)
	faqRe   = regexp.MustCompile(`<details><summary>(.*?)</summary><p>(.*?)</p></details>`)
	tagRe   = regexp.MustCompile(`<[^>]+>`)
	mainRe  = regexp.MustCompile(`<main [^>]*>`)
)

// parseLangFile reads one web/lang file: "I18N = {…};" after a comment.
func parseLangFile(b []byte) (map[string]string, error) {
	_, s, ok := strings.Cut(string(b), "I18N = ")
	if !ok {
		return nil, fmt.Errorf("no I18N table")
	}
	var m map[string]string
	err := json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimSpace(s), ";")), &m)
	return m, err
}

// share overrides the share tags of a page, for links to one result.
type share struct{ title, desc, url, image string }

// langURL is a page's address in one language. English has no parameter.
func langURL(base, path, lang string) string {
	if lang == "en" {
		return base + path
	}
	return base + path + "?lang=" + lang
}

// render returns a page with its head filled in, in lang, for a site at base.
func (s *site) render(file, lang, base string, sh share) string {
	page := string(s.files[file])
	tr := func(en string) string {
		if x := s.tr[lang][en]; x != "" {
			return x
		}
		return en
	}
	first := func(re *regexp.Regexp) string {
		if m := re.FindStringSubmatch(page); m != nil {
			return html.UnescapeString(m[1])
		}
		return ""
	}
	esc := html.EscapeString
	title, desc := tr(first(titleRe)), tr(first(descRe))

	path := ""
	for _, p := range sitePages {
		if p.file == file {
			path = p.path
		}
	}
	var h strings.Builder
	self := langURL(base, path, lang)
	if path != "" {
		fmt.Fprintf(&h, "<link rel=\"canonical\" href=\"%s\">\n", esc(self))
		for _, l := range languages {
			fmt.Fprintf(&h, "<link rel=\"alternate\" hreflang=\"%s\" href=\"%s\">\n", l, esc(langURL(base, path, l)))
		}
		fmt.Fprintf(&h, "<link rel=\"alternate\" hreflang=\"x-default\" href=\"%s\">\n", esc(base+path))
	}
	if sh.title == "" {
		sh.title = title
	}
	if sh.desc == "" {
		sh.desc = desc
	}
	if sh.url == "" {
		sh.url = self
	}
	if sh.image == "" {
		sh.image = base + "/og/site.png"
	}
	for _, t := range [][2]string{{"og:site_name", "PQ Ready"}, {"og:type", "website"}, {"og:title", sh.title}, {"og:description", sh.desc}, {"og:url", sh.url},
		{"og:image", sh.image}, {"og:image:width", "1200"}, {"og:image:height", "630"}, {"og:locale", ogLocales[lang]}} {
		if t[1] != "" && (path != "" || t[0] != "og:url") {
			fmt.Fprintf(&h, "<meta property=\"%s\" content=\"%s\">\n", t[0], esc(t[1]))
		}
	}
	h.WriteString("<meta name=\"twitter:card\" content=\"summary_large_image\">\n" +
		"<link rel=\"icon\" href=\"/favicon.ico\" sizes=\"32x32\">\n" +
		"<link rel=\"icon\" href=\"/icon.svg\" type=\"image/svg+xml\">\n" +
		"<link rel=\"apple-touch-icon\" href=\"/apple-touch-icon.png\">")
	if path != "" {
		b, _ := json.Marshal(structuredData(path, base, self, lang, title, desc, faqOf(page, tr)))
		fmt.Fprintf(&h, "\n<script type=\"application/ld+json\">%s</script>", b)
	}

	page = strings.Replace(page, `<html lang="en">`, `<html lang="`+lang+`">`, 1)
	page = replaceFirst(titleRe, page, "<title>"+esc(title)+"</title>")
	page = replaceFirst(descRe, page, `<meta name="description" content="`+esc(desc)+`">`)
	page = strings.Replace(page, "<!--head-->", h.String(), 1)
	if ns := noScript[file]; ns != "" {
		links := ""
		if path != "" {
			links = fmt.Sprintf(` <a href="%s">%s</a> · <a href="%s">%s</a> · <a href="https://github.com/mhmtkcn/pq">GitHub</a>`,
				esc(langURL("", "/why.html", lang)), esc(tr("Why it matters")), esc(langURL("", "/about.html", lang)), esc(tr("Methodology")))
		}
		note := "\n  <noscript><p class=\"noscript\">" + esc(tr(ns)) + links + "</p></noscript>"
		page = replaceFirst(mainRe, page, mainRe.FindString(page)+note)
	}
	return page
}

func replaceFirst(re *regexp.Regexp, s, with string) string {
	if loc := re.FindStringIndex(s); loc != nil {
		return s[:loc[0]] + with + s[loc[1]:]
	}
	return s
}

// faqOf reads the questions and answers on a page, as plain text.
func faqOf(page string, tr func(string) string) (qa [][2]string) {
	plain := func(s string) string { return html.UnescapeString(tagRe.ReplaceAllString(tr(s), "")) }
	for _, m := range faqRe.FindAllStringSubmatch(page, -1) {
		qa = append(qa, [2]string{plain(m[1]), plain(m[2])})
	}
	return qa
}

// structuredData describes a page as schema.org JSON-LD.
func structuredData(path, base, self, lang, title, desc string, faq [][2]string) map[string]any {
	type m = map[string]any
	author := m{"@type": "Person", "@id": "https://mehmet.akcin.net/#person", "name": "Mehmet Akcin", "url": "https://mehmet.akcin.net/"}
	page := m{"@type": "WebPage", "@id": self, "url": self, "name": title, "description": desc, "inLanguage": lang,
		"isPartOf": m{"@id": base + "/#website"}, "about": m{"@id": base + "/#app"}}
	if len(faq) > 0 {
		page["@type"] = []string{"WebPage", "FAQPage"}
		var qs []m
		for _, qa := range faq {
			qs = append(qs, m{"@type": "Question", "name": qa[0], "acceptedAnswer": m{"@type": "Answer", "text": qa[1]}})
		}
		page["mainEntity"] = qs
	}
	graph := []m{
		{"@type": "WebSite", "@id": base + "/#website", "url": base + "/", "name": "PQ Ready", "inLanguage": languages, "publisher": author},
		page,
	}
	if path == "/" {
		graph = append(graph, m{"@type": "WebApplication", "@id": base + "/#app", "name": "PQ Ready", "url": base + "/", "description": desc,
			"applicationCategory": "SecurityApplication", "operatingSystem": "Any", "browserRequirements": "Requires JavaScript",
			"softwareVersion": version, "isAccessibleForFree": true, "offers": m{"@type": "Offer", "price": "0", "priceCurrency": "USD"},
			"license": "https://www.apache.org/licenses/LICENSE-2.0", "sameAs": "https://github.com/mhmtkcn/pq",
			"image": base + "/og/site.png", "author": author})
	}
	return m{"@context": "https://schema.org", "@graph": graph}
}

// sitemap lists every page in every language.
func sitemap(base string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">` + "\n")
	esc := html.EscapeString
	for _, p := range sitePages {
		for _, lang := range languages {
			fmt.Fprintf(&b, "  <url><loc>%s</loc><changefreq>%s</changefreq>", esc(langURL(base, p.path, lang)), p.freq)
			for _, l := range languages {
				fmt.Fprintf(&b, `<xhtml:link rel="alternate" hreflang="%s" href="%s"/>`, l, esc(langURL(base, p.path, l)))
			}
			fmt.Fprintf(&b, `<xhtml:link rel="alternate" hreflang="x-default" href="%s"/></url>`+"\n", esc(base+p.path))
		}
	}
	b.WriteString("</urlset>\n")
	return b.String()
}
