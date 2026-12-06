// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

func TestTranslate(t *testing.T) {
	cases := []struct{ lang, in, want string }{
		{"pt", "IT team", "Equipe de TI"},
		{"es", "Vendor: Cloudflare", "Proveedor: Cloudflare"},
		{"tr", "3 of your subdomains (often logins, APIs or portals) still use classical encryption.", "Alt alan adlarınızdan 3 tanesi (çoğunlukla giriş sayfaları, API'ler veya portallar) hâlâ klasik şifreleme kullanıyor."},
		{"fr", "3 of your subdomains (often logins, APIs or portals) still use classical encryption.", "3 de vos sous-domaines (souvent des pages de connexion, des API ou des portails) utilisent encore un chiffrement classique."},
		{"pt", "3 of your subdomains (often logins, APIs or portals) still use classical encryption.", "3 dos seus subdomínios (muitas vezes logins, APIs ou portais) ainda usam criptografia clássica."},
		{"es", "Allowed on a.com, b.com, c.com and 2 more. Breaking the one certificate key later opens every recorded session that used it.",
			"Permitido en a.com, b.com, c.com y 2 más. Romper esa única clave de certificado en el futuro abre todas las sesiones grabadas que la usaron."},
		{"pt", "TLS 1.0 and 1.1 is past its deprecation date: Still accepted on mail.x.com. These versions were deprecated in 2021.",
			"TLS 1.0 e 1.1 já passou da data de descontinuação: Ainda aceitos em mail.x.com. Essas versões foram descontinuadas em 2021."},
		{"en", "IT team", "IT team"},
		{"pt", "something new", "something new"},
	}
	for _, c := range cases {
		if got := T(c.lang, c.in); got != c.want {
			t.Errorf("T(%s, %q) = %q, want %q", c.lang, c.in, got, c.want)
		}
	}
}

// Every translation keeps the same placeholders as the English.
func TestCatalogPlaceholders(t *testing.T) {
	for _, e := range catalog {
		want := strings.Join(reVerb.FindAllString(e.en, -1), "")
		for _, x := range []string{e.pt, e.es, e.tk, e.fr} {
			if got := strings.Join(reVerb.FindAllString(x, -1), ""); got != want || x == "" {
				t.Errorf("%q: translation %q has placeholders %q, want %q", e.en, x, got, want)
			}
		}
	}
}

func TestLocalizeCopies(t *testing.T) {
	r := &Report{Headline: "Some services use post-quantum key exchange, others don't yet.",
		Actions:  []Action{{Kind: "hsts", Title: actionTitles["hsts"], Owner: "IT team"}},
		Sections: []Section{{Title: "Website (HTTPS)"}}}
	l := localize(r, "es")
	if l.Actions[0].Owner != "Equipo de TI" || l.Sections[0].Title != "Sitio web (HTTPS)" || l.Lang != "es" {
		t.Fatalf("not translated: %+v", l)
	}
	if r.Actions[0].Owner != "IT team" || r.Sections[0].Title != "Website (HTTPS)" {
		t.Fatal("localize changed the cached report")
	}
	for k, v := range actionTitles {
		if T("pt", v) == v {
			t.Errorf("action title %s has no Portuguese", k)
		}
	}
}
