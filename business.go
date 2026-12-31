// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

// The business layer of a report: who owns each fix and roughly how long it
// takes, a plain-language risk summary, the suppliers a domain depends on,
// and how findings relate to the rules companies answer to.

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ownerEffort says who usually makes a fix and roughly how long it takes.
func ownerEffort(a Action, r *Report) (owner, effort string) {
	item := func() Item {
		if len(a.Targets) == 0 {
			return Item{}
		}
		t := a.Targets[0]
		for _, s := range r.Sections {
			if s.ID == t.Section && t.Index < len(s.Items) {
				return s.Items[t.Index]
			}
		}
		return Item{}
	}()
	switch a.Kind {
	case "keyreuse":
		if cdn := item.Facts["TLS handled by"]; cdn != "" {
			return "Vendor: " + cdn, "A setting or a support ticket"
		}
		return "Web or infrastructure team", "Half a day to a sprint (TLS library upgrade)"
	case "kexweb", "quic":
		if cdn := item.Facts["TLS handled by"]; cdn != "" {
			return "Vendor: " + cdn, "A setting or a support ticket"
		}
		return "Web or infrastructure team", "Half a day to a sprint (TLS library upgrade)"
	case "kexmail":
		if p := item.Facts["Provider"]; p != "" {
			return "Vendor: " + p, "Ask the provider; nothing to change on your side"
		}
		return "Email administrator", "Half a day (mail server and OpenSSL upgrade)"
	case "kexthird":
		return "Marketing or web team, with the vendor", "Vendor request, or swap the provider"
	case "kexother":
		return "Infrastructure team", "Half a day per service"
	case "hsts", "oldtls", "rsakex":
		return "Web or infrastructure team", "Under an hour (one config line)"
	case "mtasts":
		return "Email or DNS administrator", "An hour to publish, then 1 to 2 weeks in testing mode"
	case "caa", "httpsrr", "dnssec", "dnssecfix":
		return "DNS administrator", "15 minutes at your DNS host"
	case "ech":
		return "Web team or CDN", "A setting at most CDNs; harder on your own servers"
	case "certp256":
		return "Web team, or your CDN or certificate provider", "One certificate reissue; a setting at most CDNs"
	case "certlife", "certchain":
		return "Web or infrastructure team", "An hour to automate renewals"
	}
	return "IT team", ""
}

const impactKeyReuse = "Your website reuses the same encryption key across many connections. Whoever recovers that one key can decrypt many recorded sessions at once, not just one."

// ExecSummary is the plain-language view of a report.
type ExecSummary struct {
	Risk      string   `json:"risk"` // low, moderate, high, critical
	RiskLabel string   `json:"risk_label"`
	Headline  string   `json:"headline"`
	Impact    []string `json:"impact"`
	Good      []string `json:"good"`
}

// execSummary turns the findings into business language.
func execSummary(r *Report) ExecSummary {
	var webBad, mailBad, subBad, otherBad int
	var webOK, mailOK bool
	for _, s := range r.Sections {
		var bad, good int
		for _, it := range s.Items {
			if it.Flag || it.Status == StSkipped || it.Status == StNA || it.Status == StError {
				continue
			}
			if it.Status == StReady {
				good++
			} else if it.Status == StNotReady || it.Status == StPartial {
				bad++
			}
		}
		switch s.ID {
		case "web":
			webBad, webOK = bad, bad == 0 && good > 0
		case "mail":
			mailBad, mailOK = bad, bad == 0 && good > 0
		case "subdomains":
			subBad = bad
		case "mailclients", "otherports", "ssh":
			otherBad += bad
		}
	}
	if r.Score.Incomplete {
		return ExecSummary{Risk: "unknown", RiskLabel: "Unverified", Headline: r.Headline}
	}
	e := ExecSummary{}
	sc := r.Score.Value
	switch {
	case webBad > 0 && sc < 50:
		e.Risk, e.RiskLabel = "critical", "Critical"
	case webBad > 0 || mailBad > 0 || sc < 70:
		e.Risk, e.RiskLabel = "high", "High"
	case subBad > 0 || otherBad > 0 || sc < 85:
		e.Risk, e.RiskLabel = "moderate", "Moderate"
	default:
		e.Risk, e.RiskLabel = "low", "Low"
	}
	for _, d := range r.Deadlines {
		if d.ID == "p256ca" { // a dated outage: say it first
			e.Impact = append(e.Impact, d.Finding)
		}
	}
	if webBad > 0 {
		e.Impact = append(e.Impact, "Customer traffic to your website can be recorded today and decrypted once quantum computers are strong enough: logins, form data, session cookies.")
	}
	for _, s := range []string{"web", "subdomains"} {
		if reused := sectionItems(r, s); slices.ContainsFunc(reused, func(it Item) bool { return strings.HasPrefix(it.Facts[factKeyReuse], "Found") }) {
			e.Impact = append(e.Impact, impactKeyReuse)
			break
		}
	}
	if mailBad > 0 {
		e.Impact = append(e.Impact, "Email arriving at your company is protected with classical encryption only, so contracts, invoices and password resets sent to you could be read later.")
	}
	if subBad > 0 {
		e.Impact = append(e.Impact, fmt.Sprintf("%d of your subdomains (often logins, APIs or portals) still use classical encryption.", subBad))
	}
	if otherBad > 0 {
		e.Impact = append(e.Impact, fmt.Sprintf("%d other services (email apps, remote access, directory or IoT ports) still use classical encryption.", otherBad))
	}
	for _, it := range sectionItems(r, "mail") {
		if it.Flag && it.Status != StReady {
			e.Impact = append(e.Impact, "Full email downgrade protection could not be established for the listed MX hosts.")
		}
	}
	for _, d := range r.Deadlines {
		if d.Status == "past" {
			e.Impact = append(e.Impact, d.Title+" is past its deprecation date: "+d.Finding)
		}
	}
	if webOK {
		e.Good = append(e.Good, "The tested web connections used post-quantum key exchange.")
	}
	if mailOK {
		e.Good = append(e.Good, "The sampled mail connections used post-quantum key exchange.")
	}
	switch e.Risk {
	case "low":
		e.Headline = "Well prepared. Your customers' traffic is protected against harvest-now, decrypt-later attacks."
	case "moderate":
		e.Headline = "Mostly prepared. The main services are protected; a few secondary ones still need work."
	case "high":
		e.Headline = "Exposed. Some important traffic can be recorded now and decrypted later."
	default:
		e.Headline = "Highly exposed. The website itself uses encryption that a future quantum computer can break."
	}
	return e
}

func sectionItems(r *Report, id string) []Item {
	for _, s := range r.Sections {
		if s.ID == id {
			return s.Items
		}
	}
	return nil
}

// Supplier is a company this domain's security depends on.
type Supplier struct {
	Name   string   `json:"name"`
	Role   string   `json:"role"`
	Status string   `json:"status"` // ready, partial, not_ready, unknown
	Hosts  []string `json:"hosts,omitempty"`
}

var thirdPartyNames = []struct{ suffix, name string }{
	{"googleapis.com", "Google"}, {"gstatic.com", "Google"}, {"googletagmanager.com", "Google"}, {"google-analytics.com", "Google"},
	{"doubleclick.net", "Google"}, {"youtube.com", "YouTube"}, {"ytimg.com", "YouTube"}, {"facebook.net", "Meta"}, {"facebook.com", "Meta"},
	{"linkedin.com", "LinkedIn"}, {"licdn.com", "LinkedIn"}, {"x.com", "X"}, {"twitter.com", "X"}, {"twimg.com", "X"},
	{"cloudflare.com", "Cloudflare"}, {"cdnjs.cloudflare.com", "Cloudflare"}, {"jsdelivr.net", "jsDelivr"}, {"unpkg.com", "unpkg"},
	{"hubspot.com", "HubSpot"}, {"hs-scripts.com", "HubSpot"}, {"hotjar.com", "Hotjar"}, {"stripe.com", "Stripe"}, {"intercom.io", "Intercom"},
	{"segment.com", "Segment"}, {"typekit.net", "Adobe Fonts"}, {"shopify.com", "Shopify"}, {"wp.com", "WordPress.com"}, {"vimeo.com", "Vimeo"},
}

var dnsHosts = []struct{ suffix, name string }{
	{"domaincontrol.com", "GoDaddy"}, {"cloudflare.com", "Cloudflare"}, {"awsdns", "AWS Route 53"}, {"azure-dns", "Azure DNS"},
	{"googledomains.com", "Google Cloud DNS"}, {"google.com", "Google"}, {"nsone.net", "NS1"}, {"dnsimple.com", "DNSimple"},
	{"ultradns", "UltraDNS"}, {"akam.net", "Akamai"}, {"registrar-servers.com", "Namecheap"}, {"name-services.com", "Enom"},
	{"wixdns.net", "Wix"}, {"squarespacedns.com", "Squarespace"}, {"hostinger", "Hostinger"}, {"ovh.net", "OVHcloud"}, {"digitalocean.com", "DigitalOcean"},
}

func nameFor(host string, table []struct{ suffix, name string }) string {
	h := strings.ToLower(host)
	for _, t := range table {
		if strings.HasSuffix(h, t.suffix) || strings.Contains(h, t.suffix) {
			return t.name
		}
	}
	return ""
}

// suppliers lists who runs the TLS for this domain: CDN, mail provider,
// DNS host and the third parties the homepage loads.
func suppliers(r *Report) []Supplier {
	m := map[string]*Supplier{}
	var order []string
	add := func(name, role, status, host string) {
		k := name + "|" + role
		s, ok := m[k]
		if !ok {
			s = &Supplier{Name: name, Role: role, Status: status}
			m[k] = s
			order = append(order, k)
		}
		if host != "" && !contains(s.Hosts, host) {
			s.Hosts = append(s.Hosts, host)
		}
		// the worst result wins
		rank := map[string]int{StReady: 0, "unknown": 1, StPartial: 2, StNotReady: 3}
		if rank[status] > rank[s.Status] {
			s.Status = status
		}
	}
	norm := func(st string) string {
		switch st {
		case StReady, StPartial, StNotReady:
			return st
		}
		return "unknown"
	}
	for _, s := range r.Sections {
		for _, it := range s.Items {
			if it.Flag || it.Status == StSkipped || it.Status == StNA {
				continue
			}
			host := strings.Split(it.Target, ":")[0]
			switch s.ID {
			case "web", "subdomains":
				if cdn := it.Facts["TLS handled by"]; cdn != "" {
					add(cdn, "CDN / TLS for your website", norm(it.Status), host)
				}
			case "mail":
				if p := it.Facts["Provider"]; p != "" {
					add(p, "Inbound email", norm(it.Status), host)
				}
			case "thirdparty":
				n := nameFor(host, thirdPartyNames)
				if n == "" {
					n = baseDomain(host)
				}
				add(n, "Loaded by your homepage", norm(it.Status), host)
			case "dns":
				for _, ns := range strings.Split(it.Facts["Name servers"], ", ") {
					if n := nameFor(ns, dnsHosts); n != "" {
						st := "unknown" // no post-quantum DNSSEC exists yet
						add(n, "DNS hosting", st, "")
						break
					}
				}
			}
		}
	}
	var out []Supplier
	for _, k := range order {
		out = append(out, *m[k])
	}
	sort.SliceStable(out, func(i, j int) bool {
		rank := map[string]int{StNotReady: 0, StPartial: 1, "unknown": 2, StReady: 3}
		return rank[out[i].Status] < rank[out[j].Status]
	})
	return out
}

// ComplianceItem relates findings to a rule or framework. It's guidance for
// conversations with auditors, not a certification.
type ComplianceItem struct {
	Framework   string `json:"framework"`
	Requirement string `json:"requirement"`
	Status      string `json:"status"` // ok, attention, info
	Note        string `json:"note"`
}

func compliance(r *Report) []ComplianceItem {
	classical, oldTLS, rsaKex, cnsa := 0, false, false, false
	nistUrgent := false
	for _, s := range r.Sections {
		for _, it := range s.Items {
			if it.Flag || it.Status == StSkipped || it.Status == StNA || it.Status == StError {
				continue
			}
			if s.Counted && it.Status != StReady {
				classical++
			}
			nistUrgent = nistUrgent || it.Facts[nistDeprecatedECC] != "" || it.Facts[nistImmediate] != ""
			oldTLS = oldTLS || it.Facts["Old TLS (1.0/1.1)"] == "Accepted"
			rsaKex = rsaKex || strings.HasPrefix(it.Facts["RSA key exchange (TLS 1.2)"], "Accepted")
			cnsa = cnsa || strings.HasPrefix(it.Facts["CNSA 2.0 (ML-KEM-1024)"], "Accepted")
		}
	}
	st := func(ok bool) string {
		if ok {
			return "info"
		}
		return "attention"
	}
	var out []ComplianceItem
	out = append(out, ComplianceItem{srcNIST, "Smaller elliptic curves deprecated now; new standalone use disallowed from 2028. Other covered classical public-key algorithms deprecated from 2029 and generally planned to be disallowed from 2033. Scope varies.", st(classical == 0 && !nistUrgent),
		fmt.Sprintf("%d counted endpoints did not meet the readiness criterion. Review the separate certificate and algorithm findings; fallback and untested systems are not ruled out.", classical)})
	out = append(out, ComplianceItem{"EU PQC roadmap", "Start the transition by end of 2026; high-risk systems by end of 2030", st(classical == 0),
		"Public-facing TLS is usually one of the first systems in scope. Keep this report and the CBOM as evidence of where you stand."})
	out = append(out, ComplianceItem{"PCI DSS 4.0", "Req. 4.2.1: strong cryptography for cardholder data in transit; Req. 12.3.3: annual review of cipher suites and protocols in use", st(!oldTLS),
		map[bool]string{true: "No observed acceptance of TLS 1.0/1.1. Review coverage and internal controls separately.", false: "TLS 1.0/1.1 is still accepted, which assessors treat as not strong cryptography. The CBOM export helps with the 12.3.3 inventory."}[!oldTLS]})
	out = append(out, ComplianceItem{"DORA", "RTS (EU) 2024/1774, Art. 6 and 7: encryption policy and cryptographic controls, kept up to date with developments in cryptanalysis", st(classical == 0 && !rsaKex),
		"Review the sample alongside internal cryptographic controls and risk management records."})
	out = append(out, ComplianceItem{"NIS2", "Art. 21(2)(h): policies and procedures on cryptography and encryption", "info",
		"For essential and important entities in the EU. Use the fix list as the action plan behind your cryptography policy."})
	note := "No ML-KEM-1024 group acceptance observed. Preference and the full profile were not assessed."
	if cnsa {
		note = "At least one endpoint accepted a pure or hybrid ML-KEM-1024 group. This does not establish preference or compliance."
	}
	out = append(out, ComplianceItem{"CNSA 2.0", "For US national security systems, verify algorithm selection against the applicable profile.", "info", note})
	return out
}
