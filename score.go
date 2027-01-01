// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"math"
	"strconv"
	"strings"
)

// ScorePart is one line of the score breakdown.
type ScorePart struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Points float64 `json:"points"`
	Max    float64 `json:"max"`
	Note   string  `json:"note"`
}

// Score is a 0-100 readiness score with a letter grade and how it was built.
//
// Weights put key exchange first, because recorded traffic is the risk that
// exists today. Categories that don't apply to a domain (no mail, no
// subdomains found, optional probes not run) are left out, and the score is
// scaled to 100 over what remains, so a domain isn't punished for not
// running a service.
type Score struct {
	Incomplete bool        `json:"incomplete"`
	WebChecks  int         `json:"web_checks"`
	WebUnknown int         `json:"web_unknown"`
	Value      int         `json:"value"`
	Grade      string      `json:"grade"`
	Breakdown  []ScorePart `json:"breakdown"`
	raw        float64     // unrounded value, for working out what a fix is worth
}

const (
	wWeb        = 35 // website key exchange (apex and www)
	wSubdomains = 15 // subdomains from CT logs
	wMail       = 15 // inbound mail key exchange
	wMailPolicy = 5  // MTA-STS / DANE
	wTLS        = 15 // TLS 1.3, no TLS 1.0/1.1, no RSA key exchange, HSTS
	wDNSSEC     = 5
	wThird      = 5 // outside hosts the homepage loads
	wAgility    = 5 // CAA, HTTPS record, Encrypted Client Hello
	wExtra      = 5 // each optional probe section that ran (SSH, mail clients, NTS, resolver)
)

// statusValue is how much of an item's weight it earns.
func statusValue(st string) (float64, bool) {
	switch st {
	case StReady:
		return 1, true
	case StPartial:
		return 0.5, true
	case StNotReady:
		return 0, true
	}
	return 0, false // na, error, waiting: not scored
}

// itemsFraction averages the scored items; ok is false if none were scorable.
func itemsFraction(items []Item, skip func(Item) bool) (frac float64, n int, ready int) {
	var sum float64
	for _, it := range items {
		if skip != nil && skip(it) {
			continue
		}
		v, ok := statusValue(it.Status)
		if !ok {
			continue
		}
		sum += v
		n++
		if it.Status == StReady {
			ready++
		}
	}
	if n == 0 {
		return 0, 0, 0
	}
	return sum / float64(n), n, ready
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// A web endpoint contributes five observations: exchange, TLS version,
// old TLS, RSA key exchange and HSTS. Absence of a service is not a failure.
func webUnknown(it Item) int {
	if it.Status == StNA || it.Status == StSkipped {
		return 0
	}
	if _, ok := statusValue(it.Status); !ok {
		return 5
	}
	unknown := 0
	for _, key := range []string{"TLS version", "Old TLS (1.0/1.1)", "RSA key exchange (TLS 1.2)", "HSTS"} {
		if v := it.Facts[key]; v == "" || v == "Unverified" {
			unknown++
		}
	}
	return unknown
}

func hstsEnabled(header string) bool {
	enabled := false
	for _, part := range strings.Split(header, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !strings.EqualFold(strings.TrimSpace(k), "max-age") {
			continue
		}
		if !ok || enabled {
			return false
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		age, err := strconv.ParseUint(v, 10, 64)
		if err != nil || age == 0 {
			return false
		}
		enabled = true
	}
	return enabled
}

// tlsHygiene scores one website endpoint's TLS floor, 0..1.
func tlsHygiene(it Item) (float64, []string) {
	f := it.Facts
	var got float64
	var miss []string
	if f["TLS version"] == "TLS 1.3" {
		got += 5
	} else {
		miss = append(miss, "no TLS 1.3")
	}
	switch f["Old TLS (1.0/1.1)"] {
	case "Refused":
		got += 4
	case "Accepted":
		miss = append(miss, "TLS 1.0/1.1 on")
	default:
		miss = append(miss, "old TLS not verified")
	}
	rsa := f["RSA key exchange (TLS 1.2)"]
	switch {
	case rsa == "Refused":
		got += 4
	case strings.HasPrefix(rsa, "Accepted"):
		miss = append(miss, "RSA key exchange allowed")
	default:
		miss = append(miss, "RSA key exchange not verified")
	}
	if h := f["HSTS"]; h == "" || h == "Unverified" {
		miss = append(miss, "HSTS not verified")
	} else if hstsEnabled(h) {
		got += 2
	} else {
		miss = append(miss, "no HSTS")
	}
	return got / 15, miss
}

// ComputeScore builds the score from a finished report.
func ComputeScore(r *Report) Score {
	var parts []ScorePart
	add := func(id, name string, frac, max float64, note string) {
		parts = append(parts, ScorePart{ID: id, Name: name, Points: round1(frac * max), Max: max, Note: note})
	}
	keyNote := func(n, ready int, what string) string {
		return itoa(ready) + " of " + itoa(n) + " " + what + " " + plural(n, "uses", "use") + " post-quantum key exchange"
	}

	connections := 0 // tested on the domain's own services
	for si := range r.Sections {
		s := r.Sections[si]
		before := len(parts)
		switch s.ID {
		case "web":
			if frac, n, ready := itemsFraction(s.Items, nil); n > 0 {
				connections += n
				add("web", "Website key exchange", frac, wWeb, keyNote(n, ready, plural(n, "site name", "site names")))
			}
			var sum float64
			var n int
			var misses []string
			for _, it := range s.Items {
				if _, ok := statusValue(it.Status); !ok {
					continue
				}
				v, miss := tlsHygiene(it)
				sum += v
				n++
				for _, m := range miss {
					if !contains(misses, m) {
						misses = append(misses, m)
					}
				}
			}
			if n > 0 {
				note := "TLS 1.3, old TLS off, no RSA key exchange, HSTS"
				if len(misses) > 0 {
					note = "Missing: " + strings.Join(misses, ", ")
				}
				add("tls", "TLS configuration", sum/float64(n), wTLS, note)
			}
		case "subdomains":
			if frac, n, ready := itemsFraction(s.Items, nil); n > 0 {
				connections += n
				add("subdomains", "Subdomains", frac, wSubdomains, keyNote(n, ready, plural(n, "subdomain", "subdomains")))
			}
		case "mail":
			isPolicy := func(it Item) bool { return it.Target == "Downgrade protection" }
			if frac, n, ready := itemsFraction(s.Items, isPolicy); n > 0 {
				connections += n
				add("mail", "Email key exchange", frac, wMail, keyNote(n, ready, plural(n, "mail server", "mail servers")))
			}
			for _, it := range s.Items {
				if isPolicy(it) {
					if v, ok := statusValue(it.Status); ok {
						note := "MTA-STS enforce or DANE"
						if it.Status != StReady {
							note = "Full mail policy coverage not established"
						}
						add("mailpolicy", "Email downgrade protection", v, wMailPolicy, note)
					}
				}
			}
		case "thirdparty":
			if frac, n, ready := itemsFraction(s.Items, nil); n > 0 {
				add("thirdparty", "Third parties", frac, wThird, keyNote(n, ready, plural(n, "outside host", "outside hosts")))
			}
		case "dns":
			// DNSSEC can't be post-quantum yet, so a healthy signed zone
			// ("waiting") earns full points and an unsigned one earns none.
			if len(s.Items) > 0 {
				it := s.Items[0]
				switch it.Status {
				case StWaiting:
					v, note := 1.0, "Signed and validating"
					if dnssecWeak(it.Fix) {
						v, note = 0.6, "Signed, with weaknesses to fix"
					}
					add("dnssec", "DNSSEC", v, wDNSSEC, note)
				case StNotReady:
					add("dnssec", "DNSSEC", 0, wDNSSEC, "Not signed")
				}
			}
		case "agility":
			if frac, n, ready := itemsFraction(s.Items, nil); n > 0 {
				add("agility", "Crypto agility (CAA, HTTPS record, ECH)", frac, wAgility, itoa(ready)+" of "+itoa(n)+" in place")
			}
		case "ssh", "mailclients", "otherports", "nts", "resolver":
			if frac, n, ready := itemsFraction(s.Items, nil); n > 0 {
				connections += n
				add(s.ID, s.Title, frac, wExtra, keyNote(n, ready, plural(n, "endpoint", "endpoints")))
			}
		}
		r.Sections[si].Scored = len(parts) > before
	}

	var got, max float64
	for _, p := range parts {
		got += p.Points
		max += p.Max
	}
	sc := Score{Breakdown: parts}
	if max > 0 {
		sc.raw = 100 * got / max
		sc.Value = int(math.Round(sc.raw))
	}
	for _, it := range sectionItems(r, "web") {
		if it.Status != StNA && it.Status != StSkipped {
			sc.WebChecks += 5
			sc.WebUnknown += webUnknown(it)
		}
	}
	// DNS records alone don't make a grade: with no connection tested there is
	// nothing to say about how the domain's traffic is protected.
	sc.Incomplete = sc.WebUnknown > 0 || connections == 0
	if sc.Incomplete {
		sc.Grade = "Incomplete"
	} else {
		sc.Grade = gradeFor(sc.Value)
	}
	return sc
}

func gradeFor(v int) string {
	switch {
	case v >= 95:
		return "A+"
	case v >= 85:
		return "A"
	case v >= 70:
		return "B"
	case v >= 50:
		return "C"
	case v >= 30:
		return "D"
	}
	return "F"
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func itoa(n int) string { return strconv.Itoa(n) }

// dnssecWeak reports whether a signed zone has real problems to fix, as
// opposed to only the standing "nothing to do yet" advice.
func dnssecWeak(fixes []string) bool {
	for _, f := range fixes {
		if f != dnssecNoAction {
			return true
		}
	}
	return false
}
