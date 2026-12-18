// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/binary"
	"sort"
	"strings"
	"sync"
)

const (
	typeHTTPS = 65
	typeCAA   = 257
)

// httpsRecord is the part of an HTTPS (SVCB) record we report on.
type httpsRecord struct {
	priority uint16
	target   string
	alpn     []string
	ech      bool
}

// parseHTTPSRR reads the RDATA of an HTTPS record (RFC 9460).
func parseHTTPSRR(d []byte) (_ httpsRecord, _ bool) {
	defer guard(nil)
	var r httpsRecord
	if len(d) < 3 {
		return r, false
	}
	r.priority = binary.BigEndian.Uint16(d)
	off := 2
	var labels []string
	for {
		if off >= len(d) {
			return r, false
		}
		l := int(d[off])
		off++
		if l == 0 {
			break
		}
		if l&0xC0 != 0 || off+l > len(d) { // no compression allowed here
			return r, false
		}
		labels = append(labels, string(d[off:off+l]))
		off += l
	}
	r.target = strings.Join(labels, ".")
	for off+4 <= len(d) {
		key := binary.BigEndian.Uint16(d[off:])
		n := int(binary.BigEndian.Uint16(d[off+2:]))
		off += 4
		if off+n > len(d) {
			return r, false
		}
		v := d[off : off+n]
		off += n
		switch key {
		case 1: // alpn
			for i := 0; i < len(v); {
				l := int(v[i])
				if i+1+l > len(v) {
					break
				}
				r.alpn = append(r.alpn, string(v[i+1:i+1+l]))
				i += 1 + l
			}
		case 5: // ech
			r.ech = n > 0
		}
	}
	return r, true
}

// parseCAA returns the tag and value of a CAA record (RFC 8659).
func parseCAA(d []byte) (tag, value string, ok bool) {
	defer guard(nil)
	if len(d) < 2 {
		return "", "", false
	}
	tl := int(d[1])
	if 2+tl > len(d) {
		return "", "", false
	}
	return strings.ToLower(string(d[2 : 2+tl])), string(d[2+tl:]), true
}

// caaFor climbs from name towards the registered domain and returns the
// first CAA record set found, as RFC 8659 tells CAs to do.
func caaFor(ctx context.Context, name string) (string, []string, []string, error) {
	labels := strings.Split(name, ".")
	for i := 0; i < len(labels)-1; i++ {
		z := strings.Join(labels[i:], ".")
		r, err := queryRRs(ctx, z, typeCAA)
		if err == nil {
			err = lookupErr(r)
		}
		if err != nil {
			return "", nil, nil, err
		}
		var issue, other []string
		for _, rec := range r.records {
			if rec.typ != typeCAA {
				continue
			}
			tag, val, ok := parseCAA(rec.data)
			if !ok {
				continue
			}
			switch tag {
			case "issue", "issuewild":
				v := strings.TrimSpace(strings.SplitN(val, ";", 2)[0])
				if v == "" {
					v = "nobody"
				}
				if !contains(issue, v) {
					issue = append(issue, v)
				}
			default:
				other = append(other, tag)
			}
		}
		if len(issue) > 0 || len(other) > 0 {
			sort.Strings(issue)
			return z, issue, other, nil
		}
	}
	return "", nil, nil, nil
}

func httpsRecords(ctx context.Context, name string) ([]httpsRecord, error) {
	r, err := queryRRs(ctx, name, typeHTTPS)
	if err == nil {
		err = lookupErr(r)
	}
	if err != nil {
		return nil, err
	}
	var out []httpsRecord
	for _, rec := range r.records {
		if rec.typ != typeHTTPS {
			continue
		}
		if h, ok := parseHTTPSRR(rec.data); ok {
			out = append(out, h)
		}
	}
	return out, nil
}

// checkAgility looks at DNS records that make the move to post-quantum
// certificates and protocols smoother: CAA (who may issue certificates),
// HTTPS records (HTTP/3 and parameters published in DNS) and Encrypted
// Client Hello (hides which site a visitor connects to).
func (c *Checker) checkAgility(ctx context.Context, domain string) Section {
	s := Section{
		ID:    "agility",
		Title: "Crypto agility and privacy (DNS)",
		Why:   "Not post-quantum by themselves, but they decide how smoothly you can switch. CAA controls which CAs may issue your certificates when post-quantum certificates arrive; HTTPS records announce HTTP/3 and Encrypted Client Hello, which hides the site name that TLS otherwise sends in clear.",
	}
	var wg sync.WaitGroup
	var caaZone string
	var issuers, otherTags []string
	var caaErr error
	recs := map[string][]httpsRecord{}
	var mu sync.Mutex
	var httpsErr error
	wg.Add(1)
	go func() { defer wg.Done(); caaZone, issuers, otherTags, caaErr = caaFor(ctx, domain) }()
	for _, h := range []string{domain, "www." + domain} {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			r, err := httpsRecords(ctx, h)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				httpsErr = err
				return
			}
			if len(r) > 0 {
				recs[h] = r
			}
		}(h)
	}
	wg.Wait()

	caa := Item{Target: "CAA (who may issue certificates)", Facts: map[string]string{}}
	switch {
	case caaErr != nil:
		caa.Status, caa.Summary = StError, "Couldn't look up CAA records: "+caaErr.Error()
	case len(issuers) == 0:
		caa.Status = StNotReady
		caa.Summary = "No CAA records, so any public CA may issue certificates for this domain."
		caa.Facts["CAA"] = "Not published"
		caa.Fix = []string{"Publish CAA records naming the CAs you use, for example `" + domain + `. CAA 0 issue "letsencrypt.org"` + "`. When you move to post-quantum certificates you change one record, and nobody else can get a certificate for your names in the meantime."}
	default:
		caa.Status = StReady
		caa.Summary = "CAA records limit which CAs may issue certificates."
		caa.Facts["Allowed issuers"] = strings.Join(issuers, ", ")
		if caaZone != domain {
			caa.Facts["Published at"] = caaZone
		}
		if contains(otherTags, "iodef") {
			caa.Facts["Violation reports (iodef)"] = "Set"
		}
	}

	hr := Item{Target: "HTTPS record (RFC 9460)", Facts: map[string]string{}}
	ech := Item{Target: "Encrypted Client Hello", Facts: map[string]string{}}
	var names, alpns []string
	anyECH := false
	for h, rs := range recs {
		names = append(names, h)
		for _, r := range rs {
			for _, a := range r.alpn {
				if !contains(alpns, a) {
					alpns = append(alpns, a)
				}
			}
			anyECH = anyECH || r.ech
		}
	}
	sort.Strings(names)
	switch {
	case httpsErr != nil && len(recs) == 0:
		hr.Status, hr.Summary = StError, "Couldn't look up HTTPS records: "+httpsErr.Error()
		ech.Status, ech.Summary = StError, hr.Summary
	case len(recs) == 0:
		hr.Status = StPartial
		hr.Summary = "No HTTPS record. Browsers learn about HTTP/3 and ECH only after a first visit."
		hr.Facts["HTTPS record"] = "Not published"
		hr.Fix = []string{"Publish an HTTPS (type 65) DNS record. Most CDNs do it with one switch; it lets browsers use HTTP/3 and Encrypted Client Hello from the first connection."}
	default:
		hr.Status = StReady
		hr.Summary = "Published for " + strings.Join(names, " and ") + "."
		hr.Facts["HTTPS record"] = "Published"
		if len(alpns) > 0 {
			hr.Facts["Protocols (ALPN)"] = strings.Join(alpns, ", ")
		}
	}
	if ech.Status == "" {
		if anyECH {
			ech.Status = StReady
			ech.Summary = "The HTTPS record carries an ECH key, so browsers can hide which site they're visiting."
			ech.Facts["ECH"] = "Advertised"
		} else {
			ech.Status = StNotReady
			ech.Summary = "No ECH key published. The site name is sent in clear in every TLS handshake."
			ech.Facts["ECH"] = "Not advertised"
			ech.Fix = []string{"Turn on Encrypted Client Hello if your CDN or server supports it (many CDNs offer it, and recent nginx and Caddy releases have it). It publishes an ECH key in the HTTPS record."}
		}
	}
	s.Items = []Item{caa, hr, ech}
	s.Status = rollup(s.Items)
	return s
}
