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
	srcNIST = "NIST transition schedule (30 Dec 2026)"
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
	var rsaKex, oldTLS, longLife, p256, deprecatedECC, immediate []string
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
			if f[nistDeprecatedECC] != "" && !contains(deprecatedECC, name) {
				deprecatedECC = append(deprecatedECC, name)
			}
			if f[nistImmediate] != "" && !contains(immediate, name) {
				immediate = append(immediate, name)
			}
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
		{"2026-12-30", "Smaller elliptic curves deprecated; migrate now", srcNIST},
		{"2028-01-01", "Smaller curves disallowed for new standalone protection", srcNIST},
		{"2029-01-01", "Other covered classical public-key algorithms deprecated", srcNIST},
		{"2030", "High-risk systems in the EU moved to post-quantum", srcEU},
		{"2033-01-01", "Covered classical public-key algorithms generally planned to be disallowed", srcNIST},
	}}
	switch {
	case total == 0:
		kex.Status, kex.Finding = "waiting", "No connection could be tested."
	case classical == 0:
		kex.Status, kex.Finding = "ok", fmt.Sprintf("All %d counted endpoints met the key-exchange readiness criterion; authentication and fallback are separate.", total)
	default:
		kex.Status = "risk"
		kex.Finding = fmt.Sprintf("%d of %d counted endpoints did not meet the key-exchange readiness criterion. Review the observed groups and missing evidence.", classical, total)

	}
	out = append(out, kex)

	rk := Deadline{ID: "rsakex", Title: "RSA key exchange (no forward secrecy)", Milestones: []Milestone{
		{"2029-01-01", "RSA deprecated under revised NIST guidance", srcNIST}, {"2033-01-01", "RSA generally planned to be disallowed", srcNIST},
	}}
	if len(rsaKex) == 0 && (r.Score.Incomplete || webEndpoints == 0) {
		rk.Status, rk.Finding = "waiting", "RSA key exchange could not be ruled out."
	} else if len(rsaKex) > 0 {
		rk.Status = "risk"
		rk.Finding = "Allowed on " + list(rsaKex) + ". Breaking the certificate key later can expose recorded sessions that used it."
		rk.YearsLeft = yearsLeft(2029, now)
	} else {
		rk.Status, rk.Finding = "ok", "Not offered on the tested web servers."
	}
	out = append(out, rk)

	// Observed classical keys and signature readiness are separate from the
	// negotiated key exchange. A successful hybrid connection is not proof
	// of migration of the certificate chain.
	sig := Deadline{ID: "certs", Title: "Certificate authentication", Status: "waiting",
		Finding: "Review observed certificate keys and signing algorithms with your CA. A hybrid key exchange does not prove post-quantum authentication; unobserved paths remain unknown.",
		Milestones: []Milestone{
			{"2026-12-30", "Smaller elliptic curves deprecated; migrate now", srcNIST},
			{"2028-01-01", "Smaller curves disallowed for new standalone protection", srcNIST},
			{"2029-01-01", "Other covered classical public-key algorithms deprecated", srcNIST},
			{"2033-01-01", "Covered classical public-key algorithms generally planned to be disallowed", srcNIST},
		}}
	out = append(out, sig)
	if len(deprecatedECC) > 0 {
		d := Deadline{ID: "nist-ecc", Title: "Deprecated elliptic-curve cryptography", Status: "risk",
			Finding:    fmt.Sprintf("Deprecated elliptic-curve keys or standalone key exchange observed on %s. Review migration now. Approved ML-KEM hybrid use is distinct.", list(deprecatedECC)),
			Milestones: sig.Milestones[:2]}
		if now.Year() >= 2028 {
			d.Status = "past"
		}
		out = append([]Deadline{d}, out...)
	}
	if len(immediate) > 0 {
		out = append([]Deadline{{ID: "nist-immediate", Title: "Legacy cryptography: immediate mitigation", Status: "past",
			Finding:    fmt.Sprintf("Legacy DSA evidence observed on %s. Verify the configuration and mitigate immediately.", list(immediate)),
			Milestones: []Milestone{{"2026-12-30", "Immediate mitigation advised for DSA, deprecated DH groups and pairing-based cryptography", "US joint statement (30 Dec 2026)"}}}}, out...)
	}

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
