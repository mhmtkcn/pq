// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"math"
	"sort"
	"strings"
)

// Snippet is copy-paste configuration for one stack.
type Snippet struct {
	Stack string `json:"stack"`
	Code  string `json:"code"`
}

// ActionTarget points at the result an action fixes.
type ActionTarget struct {
	Section string `json:"section"`
	Index   int    `json:"index"`
	Target  string `json:"target"`
}

// Action is one thing to fix, with what it's worth on the score. The same
// fix on several hosts is one action.
type Action struct {
	Kind     string         `json:"kind"`
	Title    string         `json:"title,omitempty"` // a few plain words, for summaries and tickets
	Text     string         `json:"text"`
	Points   float64        `json:"points"`
	Targets  []ActionTarget `json:"targets"`
	Snippets []Snippet      `json:"snippets,omitempty"`
	Owner    string         `json:"owner,omitempty"`
	Effort   string         `json:"effort,omitempty"`
}

// Projection is the score after every action is done.
type Projection struct {
	Value int    `json:"value"`
	Grade string `json:"grade"`
	Fixes int    `json:"fixes"`
}

func isKex(kind string) bool { return strings.HasPrefix(kind, "kex") }

// fixKind sorts a fix into what it changes, so its effect on the score can
// be worked out and the right snippets attached.
func fixKind(section string, it Item, fix string) string {
	switch {
	case fix == dnssecNoAction:
		return "note"
	case strings.Contains(fix, "Strict-Transport-Security"):
		return "hsts"
	case strings.HasPrefix(fix, "Turn off TLS 1.0 and 1.1"):
		return "oldtls"
	case strings.Contains(fix, "TLS_RSA_WITH_"):
		return "rsakex"
	case strings.HasPrefix(fix, "Automate certificate renewal"):
		return "certlife"
	case strings.HasPrefix(fix, fixKeyReuse):
		return "keyreuse"
	case strings.HasPrefix(fix, fixP256CA):
		return "certp256"
	case strings.HasPrefix(fix, "Replace the weak certificate"):
		return "certchain"
	case strings.HasPrefix(fix, "Enable X25519MLKEM768 for HTTP/3"):
		return "quic"
	case it.Flag:
		return "mtasts"
	}
	switch section {
	case "dns":
		if it.Status == StNotReady {
			return "dnssec"
		}
		return "dnssecfix"
	case "agility":
		switch {
		case strings.HasPrefix(it.Target, "CAA"):
			return "caa"
		case strings.HasPrefix(it.Target, "HTTPS record"):
			return "httpsrr"
		}
		return "ech"
	case "web", "subdomains":
		return "kexweb"
	case "mail":
		return "kexmail"
	case "thirdparty":
		return "kexthird"
	}
	return "kexother"
}

// apply changes a result the way doing the fix would.
func apply(kind string, sec *Section, it *Item) {
	switch {
	case isKex(kind), kind == "quic":
		it.Status = StReady
		if sec.ID == "web" || sec.ID == "subdomains" {
			it.Facts["TLS version"] = "TLS 1.3"
		}
	case kind == "hsts":
		it.Facts["HSTS"] = "max-age=31536000"
	case kind == "oldtls":
		it.Facts["Old TLS (1.0/1.1)"] = "Refused"
	case kind == "rsakex":
		it.Facts["RSA key exchange (TLS 1.2)"] = "Refused"
	case kind == "mtasts", kind == "caa", kind == "httpsrr", kind == "ech":
		it.Status = StReady
	case kind == "dnssec":
		it.Status = StWaiting
		it.Fix = []string{dnssecNoAction}
	case kind == "dnssecfix":
		it.Fix = []string{dnssecNoAction}
	}
}

func cloneSections(in []Section) []Section {
	out := make([]Section, len(in))
	for i, s := range in {
		out[i] = s
		out[i].Items = make([]Item, len(s.Items))
		for j, it := range s.Items {
			out[i].Items[j] = copyItem(it)
		}
	}
	return out
}

// planActions fills in the report's actions (what to fix, each with the
// points it's worth), the projected score once all are done, and the
// informational notes that aren't actions.
func planActions(r *Report) {
	byKey := map[actionKey]*Action{}
	var order []actionKey
	for si, s := range r.Sections {
		for ii, it := range s.Items {
			if it.Status == StSkipped || it.Status == StNA {
				continue
			}
			// The key-exchange fixes for one result are one job: merge them.
			var kexText []string
			for _, f := range it.Fix {
				k := fixKind(s.ID, it, f)
				switch {
				case k == "note":
					if !contains(r.Notes, f) {
						r.Notes = append(r.Notes, f)
					}
					continue
				case isKex(k):
					kexText = append(kexText, f)
					continue
				}
				add(byKey, &order, actionKey{k, f}, r.Sections[si].ID, ii, it.Target)
			}
			if len(kexText) > 0 {
				add(byKey, &order, actionKey{fixKind(s.ID, it, kexText[0]), strings.Join(kexText, " ")}, r.Sections[si].ID, ii, it.Target)
			}
		}
	}
	base := r.Score.raw
	all := &Report{Sections: cloneSections(r.Sections)}
	for _, k := range order {
		a := byKey[k]
		trial := &Report{Sections: cloneSections(r.Sections)}
		for _, t := range a.Targets {
			for si := range trial.Sections {
				if trial.Sections[si].ID == t.Section {
					apply(a.Kind, &trial.Sections[si], &trial.Sections[si].Items[t.Index])
					apply(a.Kind, &all.Sections[si], &all.Sections[si].Items[t.Index])
				}
			}
		}
		a.Points = math.Max(0, round1(ComputeScore(trial).raw-base))
		a.Snippets = snippetsFor(a.Kind, r)
		a.Owner, a.Effort = ownerEffort(*a, r)
		a.Title = actionTitles[a.Kind]
		r.Actions = append(r.Actions, *a)
	}
	rank := map[string]int{"kexweb": 0, "kexmail": 1, "quic": 2, "mtasts": 3, "kexother": 4, "rsakex": 5, "oldtls": 6, "hsts": 7, "dnssec": 8, "caa": 9, "httpsrr": 10, "ech": 11, "dnssecfix": 12, "kexthird": 13, "certchain": 14, "certlife": 15}
	sort.SliceStable(r.Actions, func(i, j int) bool {
		a, b := r.Actions[i], r.Actions[j]
		// A dated outage comes before anything measured in points.
		if x, y := a.Kind == "certp256", b.Kind == "certp256"; x != y {
			return x
		}
		if a.Points != b.Points {
			return a.Points > b.Points
		}
		return rank[a.Kind] < rank[b.Kind]
	})
	n := 0
	for _, a := range r.Actions {
		if a.Points > 0 {
			n++
		}
	}
	if n > 0 && !r.Score.Incomplete {
		p := ComputeScore(all)
		r.Projected = &Projection{Value: p.Value, Grade: p.Grade, Fixes: n}
	}
}

type actionKey struct{ kind, text string }

func add(m map[actionKey]*Action, order *[]actionKey, k actionKey, section string, idx int, target string) {
	a, ok := m[k]
	if !ok {
		a = &Action{Kind: k.kind, Text: k.text}
		m[k] = a
		*order = append(*order, k)
	}
	a.Targets = append(a.Targets, ActionTarget{Section: section, Index: idx, Target: target})
}

// mxHosts lists the inbound mail servers found in the report.
func mxHosts(r *Report) []string {
	var out []string
	for _, s := range r.Sections {
		if s.ID != "mail" {
			continue
		}
		for _, it := range s.Items {
			if !it.Flag && strings.HasSuffix(it.Target, ":25") {
				out = append(out, strings.TrimSuffix(it.Target, ":25"))
			}
		}
	}
	return out
}

// snippetsFor returns copy-paste configuration for a kind of fix.
func snippetsFor(kind string, r *Report) []Snippet {
	d := r.Domain
	switch kind {
	case "kexweb", "quic":
		return []Snippet{
			{"nginx", "# nginx built with OpenSSL 3.5 or later\nssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"},
			{"Caddy", "# Caddy 2.10 or later offers X25519MLKEM768 by default.\n# Only if you set curves yourself, put it first:\n" + d + " {\n\ttls {\n\t\tcurves x25519mlkem768 x25519 secp256r1\n\t}\n}"},
			{"HAProxy", "# HAProxy built with OpenSSL 3.5 or later (or AWS-LC)\nglobal\n    ssl-default-bind-options ssl-min-ver TLSv1.2\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-256"},
			{"Apache", "# Apache 2.4 with OpenSSL 3.5 or later\nSSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1"},
			{"Go", "// Go 1.24 or later offers X25519MLKEM768 by default.\n// If you set CurvePreferences, keep it first:\ncfg := &tls.Config{\n\tMinVersion:       tls.VersionTLS12,\n\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},\n}"},
		}
	case "kexmail":
		return []Snippet{
			{"Postfix", "# main.cf (verify Postfix and OpenSSL 3.5+ group support first)\nsmtpd_tls_mandatory_protocols = >=TLSv1.2\ntls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1"},
			{"Exim", "# Exim built with OpenSSL 3.5+\ntls_eccurve = X25519MLKEM768:X25519:prime256v1"},
			{"Hosted mail", "Google Workspace, Microsoft 365 and other hosted providers run these servers.\nThere's nothing to configure on your side; ask the provider for their ML-KEM timeline."},
		}
	case "hsts":
		h := `max-age=31536000; includeSubDomains`
		return []Snippet{
			{"nginx", `add_header Strict-Transport-Security "` + h + `" always;`},
			{"Caddy", d + " {\n\theader Strict-Transport-Security \"" + h + "\"\n}"},
			{"HAProxy", `http-response set-header Strict-Transport-Security "` + h + `"`},
			{"Apache", `Header always set Strict-Transport-Security "` + h + `"`},
			{"Go", `w.Header().Set("Strict-Transport-Security", "` + h + `")`},
		}
	case "oldtls":
		return []Snippet{
			{"nginx", "ssl_protocols TLSv1.2 TLSv1.3;"},
			{"Caddy", "# Caddy never enables TLS 1.0/1.1. If you set protocols, use:\ntls {\n\tprotocols tls1.2 tls1.3\n}"},
			{"HAProxy", "global\n    ssl-default-bind-options ssl-min-ver TLSv1.2"},
			{"Apache", "SSLProtocol -all +TLSv1.2 +TLSv1.3"},
			{"Go", "cfg := &tls.Config{MinVersion: tls.VersionTLS12}"},
		}
	case "rsakex":
		c := "ECDHE+AESGCM:ECDHE+CHACHA20"
		return []Snippet{
			{"nginx", "ssl_ciphers " + c + ";\nssl_prefer_server_ciphers off;"},
			{"Caddy", "# Caddy never offers RSA key exchange. Remove any cipher_suites\n# line that adds TLS_RSA_WITH_* suites."},
			{"HAProxy", "global\n    ssl-default-bind-ciphers " + c},
			{"Apache", "SSLCipherSuite " + c},
			{"Go", "// Go 1.22+ leaves RSA key exchange out by default.\n// Remove tls.TLS_RSA_WITH_* from Config.CipherSuites if you set it,\n// and don't set GODEBUG=tlsrsakex=1."},
		}
	case "mtasts":
		mx := mxHosts(r)
		if len(mx) == 0 {
			mx = []string{"mx1." + d}
		}
		var lines []string
		for _, m := range mx {
			lines = append(lines, "mx: "+m)
		}
		return []Snippet{
			{"DNS", "_mta-sts." + d + ".  TXT  \"v=STSv1; id=" + r.CheckedAt.Format("20060102") + "01\"\n_smtp._tls." + d + ".  TXT  \"v=TLSRPTv1; rua=mailto:tls-reports@" + d + "\""},
			{"Policy file", "# Serve at https://mta-sts." + d + "/.well-known/mta-sts.txt\n# (from a host that offers X25519MLKEM768, such as Caddy 2.10+)\nversion: STSv1\nmode: testing\n" + strings.Join(lines, "\n") + "\nmax_age: 86400\n\n# After a week or two of clean TLS reports: mode: enforce, max_age: 604800,\n# and change the id in the TXT record."},
		}
	case "caa":
		return []Snippet{{"DNS", d + ".  CAA  0 issue \"letsencrypt.org\"\n" + d + ".  CAA  0 issuewild \";\"\n" + d + ".  CAA  0 iodef \"mailto:security@" + d + "\"\n; list every CA you actually use, one issue line each"}}
	case "httpsrr":
		return []Snippet{
			{"DNS", d + ".  HTTPS  1 . alpn=\"h3,h2\"\nwww." + d + ".  HTTPS  1 . alpn=\"h3,h2\""},
			{"CDN", "Most CDNs publish HTTPS records for you once HTTP/3 is on."},
		}
	case "ech":
		return []Snippet{
			{"Caddy", "# Caddy 2.10+ (global options): publishes the ECH key in DNS\n# through a supported DNS provider module\n{\n\tdns <provider> ...\n\tech ech." + d + "\n}"},
			{"CDN", "If a CDN serves this site, turn on Encrypted Client Hello in its TLS settings."},
		}
	case "dnssec":
		return []Snippet{{"DNS host", "1. Turn on DNSSEC signing at your DNS host (choose ECDSA P-256, algorithm 13).\n2. Copy the DS record it shows you to your registrar.\n3. Re-run this check: the chain of trust should validate."}}
	case "certlife":
		return []Snippet{
			{"certbot", "# renews automatically twice a day via its systemd timer\nsudo certbot certonly --webroot -w /var/www/html -d " + d + " -d www." + d + "\nsystemctl list-timers | grep certbot"},
			{"Caddy", "# Caddy gets and renews certificates by itself\n" + d + " {\n\treverse_proxy 127.0.0.1:8080\n}"},
		}
	}
	return nil
}
