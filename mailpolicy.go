// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RFC 8461 §3.3. Keep normal HTTPS certificate verification and send
// every connection through the same address and budget checks as TLS.
func (c *Checker) policyClient() *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{DialContext: c.dialer.DialContext, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *Checker) stsMode(ctx context.Context, domain string, hosts []string) string {
	txts, err := c.resolver.LookupTXT(ctx, "_mta-sts."+domain)
	if err != nil && !notFound(err) {
		return "Unverified"
	}
	found := false
	for _, txt := range txts {
		fields := strings.Split(txt, ";")
		if strings.TrimSpace(fields[0]) != "v=STSv1" {
			continue
		}
		if found {
			return "Invalid policy record"
		}
		valid := false
		for _, f := range fields[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(f), "=")
			if k != "id" {
				continue
			}
			if valid || !ok || len(v) < 1 || len(v) > 32 || strings.Trim(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
				return "Invalid policy record"
			}
			valid = true
		}
		if !valid {
			return "Invalid policy record"
		}
		found = true
	}
	if !found {
		return "Not published"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
	if err != nil {
		return "Unverified"
	}
	resp, err := c.policyClient().Do(req)
	if err != nil {
		return "Unverified"
	}
	defer resp.Body.Close()
	return policyMode(resp, hosts)
}

func policyMode(resp *http.Response, hosts []string) string {
	if resp.StatusCode != http.StatusOK {
		return "Unverified"
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "text/plain" {
		return "Invalid policy"
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit {
		return "Unverified"
	}
	fields := map[string]string{}
	patterns := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		k, v, ok := strings.Cut(strings.TrimSuffix(line, "\r"), ":")
		v = strings.Trim(v, " \t")
		if !ok || v == "" {
			return "Invalid policy"
		}
		switch k {
		case "version", "mode", "max_age":
			if fields[k] != "" {
				return "Invalid policy"
			}
			fields[k] = v
		case "mx":
			v = strings.ToLower(v)
			if len(v) > 253 || !domainRe.MatchString(strings.TrimPrefix(v, "*.")) {
				return "Invalid policy"
			}
			patterns[v] = true
		}
	}
	age, err := strconv.ParseUint(fields["max_age"], 10, 32)
	if err != nil || age > 31557600 || len(fields["max_age"]) > 8 || fields["version"] != "STSv1" {
		return "Invalid policy"
	}
	mode := fields["mode"]
	if mode == "none" {
		return mode
	}
	if (mode != "enforce" && mode != "testing") || len(patterns) == 0 || len(hosts) == 0 {
		return "Invalid policy"
	}
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		_, suffix, _ := strings.Cut(host, ".")
		if !patterns[host] && !patterns["*."+suffix] {
			return "MX coverage incomplete"
		}
	}
	return mode
}

// Report TLSA publication only. No certificate match is inferred from the AD bit.
func tlsaPublished(r rrResult) bool {
	if !r.validated || r.rcode != 0 {
		return false
	}
	for _, rec := range r.records {
		b := rec.data
		if rec.typ != 52 || len(b) < 4 || (b[0] != 2 && b[0] != 3) || b[1] > 1 {
			continue
		}
		if b[2] == 0 || b[2] == 1 && len(b) == 35 || b[2] == 2 && len(b) == 67 {
			return true
		}
	}
	return false
}
