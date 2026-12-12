// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"
	"time"
)

// Milestone is a published date that applies to a finding.
type Milestone struct {
	Date   string `json:"date"` // "2030" or "2027-03"
	What   string `json:"what"`
	Source string `json:"source"`
}

// Deadline maps what this domain uses to the dates when it stops being
// acceptable. Status: "past" (already due), "risk" (still in use, with a date
// ahead), "ok" (nothing in use that the date affects), "waiting" (no fix
// exists yet).
type Deadline struct {
	ID         string      `json:"id"`
	Title      string      `json:"title"`
	Status     string      `json:"status"`
	Finding    string      `json:"finding"`
	YearsLeft  *int        `json:"years_left,omitempty"`
	Milestones []Milestone `json:"milestones"`
}

const (
	srcNIST = "NIST IR 8547"
	srcEU   = "EU PQC roadmap"
	srcCNSA = "NSA CNSA 2.0"
	srcCAB  = "CA/Browser Forum SC-081"
	srcRFC  = "RFC 8996"
	srcP256 = "Chrome and Edge announcements, December 2026"
)

const p256Sample = "A locally verified path for %s includes a P-256 CA. Check the Chrome Root Store path before 15 March 2027. Browser impact is unconfirmed."

// p256Warning is the finding of the Chrome and Edge P-256 deadline when a
// report is affected by it, or "".
func p256Warning(r *Report) string {
	for _, d := range r.Deadlines {
		if d.ID == "p256ca" && d.Status == "risk" {
			return d.Finding
		}
	}
	return ""
}

func yearsLeft(year int, now time.Time) *int {
	n := year - now.Year()
	if n < 0 {
		n = 0
	}
	return &n
}

// buildDeadlines reads the report's results and lines them up against the
// published transition dates.
func buildDeadlines(r *Report, now time.Time) []Deadline {
	var classical, pq, total int
	var rsaKex, oldTLS, longLife, p256 []string
	cnsa := 0
	webEndpoints := 0
	for _, s := range r.Sections {
		for _, it := range s.Items {
			if it.Flag || it.Status == StSkipped || it.Status == StNA || it.Status == StError {
				continue
			}
			if s.Counted {
				total++
				switch it.Status {
				case StReady:
					pq++
				default:
					classical++
				}
			}
			f := it.Facts
			name := strings.TrimSuffix(it.Target, ":443")
			if strings.HasPrefix(f["RSA key exchange (TLS 1.2)"], "Accepted") {
				rsaKex = append(rsaKex, name)
			}
			if f["Old TLS (1.0/1.1)"] == "Accepted" {
				oldTLS = append(oldTLS, name)
			}
			if strings.HasPrefix(f[factP256CA], "P-256 CA observed:") && !contains(p256, name) {
				p256 = append(p256, name)
			}
			if l := f["Certificate lifetime"]; l != "" {
				var days int
				fmt.Sscanf(l, "%d", &days)
				if days > 100 {
					longLife = append(longLife, name)
				}
			}
			if s.ID == "web" {
				webEndpoints++
				if strings.HasPrefix(f["CNSA 2.0 (ML-KEM-1024)"], "Accepted") {
					cnsa++
				}
			}
		}
	}
	list := func(xs []string) string {
		if len(xs) > 3 {
			return strings.Join(xs[:3], ", ") + fmt.Sprintf(" and %d more", len(xs)-3)
		}
		return strings.Join(xs, ", ")
	}
	var out []Deadline

	kex := Deadline{ID: "kex", Title: "Classical key exchange (ECDH, RSA)", Milestones: []Milestone{
		{"2030", "Covered quantum-vulnerable key establishment deprecated under NIST guidance", srcNIST},
		{"2030", "High-risk systems in the EU moved to post-quantum", srcEU},
		{"2035", "Disallowed for US federal use", srcNIST},
	}}
	switch {
	case total == 0:
		kex.Status, kex.Finding = "waiting", "No connection could be tested."
	case classical == 0:
		kex.Status, kex.Finding = "ok", fmt.Sprintf("All %d tested connections already use ML-KEM.", total)
	default:
		kex.Status = "risk"
		kex.Finding = fmt.Sprintf("%d of %d tested connections still use classical key exchange. Traffic recorded today can be decrypted once a large quantum computer exists, whatever the date.", classical, total)
		kex.YearsLeft = yearsLeft(2030, now)
	}
	out = append(out, kex)

	rk := Deadline{ID: "rsakex", Title: "RSA key exchange (no forward secrecy)", Milestones: []Milestone{
		{"2030", "RSA deprecated", srcNIST}, {"2035", "RSA disallowed", srcNIST},
	}}
	if len(rsaKex) == 0 && (r.Score.Incomplete || webEndpoints == 0) {
		rk.Status, rk.Finding = "waiting", "RSA key exchange could not be ruled out."
	} else if len(rsaKex) > 0 {
		rk.Status = "risk"
		rk.Finding = "Allowed on " + list(rsaKex) + ". Breaking the one certificate key later opens every recorded session that used it."
		rk.YearsLeft = yearsLeft(2030, now)
	} else {
		rk.Status, rk.Finding = "ok", "Not offered on the tested web servers."
	}
	out = append(out, rk)

	sig := Deadline{ID: "certs", Title: "Classical certificates (RSA, ECDSA)", Status: "waiting",
		Finding: "Every certificate found is signed with a classical algorithm, like everyone's. Public CAs can't issue ML-DSA certificates for browsers yet, so the move will be a renewal once they can.",
		Milestones: []Milestone{
			{"2030", "RSA-2048 and P-256 signatures deprecated", srcNIST},
			{"2035", "Disallowed for US federal use", srcNIST},
		}}
	out = append(out, sig)

	life := Deadline{ID: "lifetime", Title: "Certificate lifetime", Milestones: []Milestone{
		{"2026-03", "Public TLS certificates limited to 200 days", srcCAB},
		{"2027-03", "Limited to 100 days", srcCAB},
		{"2029-03", "Limited to 47 days", srcCAB},
	}}
	if len(longLife) > 0 {
		life.Status = "risk"
		life.Finding = "Certificates over 100 days on " + list(longLife) + ". Automate renewal before March 2027."
		life.YearsLeft = yearsLeft(2027, now)
	} else {
		if r.Score.Incomplete || webEndpoints == 0 {
			life.Status, life.Finding = "waiting", "Certificate lifetime coverage is incomplete."
		} else {
			life.Status, life.Finding = "ok", "Certificates found are 100 days or shorter, so renewal is likely already automated."
		}
	}
	out = append(out, life)

	// Shown only to those it affects: for everyone else it is one more row
	// that says nothing.
	if len(p256) > 0 {
		d := Deadline{ID: "p256ca", Title: "Chrome and Edge: certificate authorities with P-256 keys", Status: "risk",
			Finding:    fmt.Sprintf(p256Sample, list(p256)),
			Milestones: []Milestone{{"2027-03", "Chrome and Edge stop trusting certificate authorities with P-256 keys", srcP256}}}
		if !now.Before(p256Distrust) {
			d.Status = "past"
		}
		out = append([]Deadline{d}, out...) // the nearest date, so it goes first
	}

	if len(oldTLS) > 0 {
		out = append(out, Deadline{ID: "oldtls", Title: "TLS 1.0 and 1.1", Status: "past",
			Finding:    "Still accepted on " + list(oldTLS) + ". These versions were deprecated in 2021.",
			Milestones: []Milestone{{"2021-03", "TLS 1.0 and 1.1 deprecated", srcRFC}}})
	}

	if webEndpoints > 0 {
		c := Deadline{ID: "cnsa", Title: "CNSA 2.0 (US national security systems)", Milestones: []Milestone{
			{"2025", "Web servers and cloud services support and prefer ML-KEM-1024", srcCNSA},
			{"2033", "ML-KEM-1024 only", srcCNSA},
		}}
		c.Status = "waiting"
		c.Finding = fmt.Sprintf("ML-KEM-1024 group acceptance observed on %d of %d web endpoints. Preference and profile compliance were not tested.", cnsa, webEndpoints)
		out = append(out, c)
	}
	return out
}
