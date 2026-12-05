// Copyright (c) 2026 Mehmet Akcin. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

var icon = map[string]string{
	StReady: "✅", StPartial: "🟡", StNotReady: "❌", StWaiting: "⏳", StNA: "➖", StError: "⚠️",
}

var words = map[string]string{
	StReady: "Ready", StPartial: "Partly ready", StNotReady: "Not ready",
	StWaiting: "Waiting on standards", StNA: "Not present", StError: "Couldn't check",
}

// runCheck implements `pqready check [flags] domain...`.
// Exit code: 0 all ready, 1 at least one domain not fully ready, 2 bad input or nothing reachable.
func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	format := fs.String("format", "text", "output format: text, markdown or json")
	timeout := fs.Duration("timeout", 45*time.Second, "time limit per domain")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pqready check [-format text|markdown|json] domain [domain...]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() == 0 {
		fs.Usage()
		return 2
	}

	checker := NewChecker(true)
	var reports []*Report
	code := 0
	for _, raw := range fs.Args() {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
			d, ok := normalizeDomain(part)
			if !ok {
				fmt.Fprintf(os.Stderr, "skipping %q: not a domain name\n", part)
				code = 2
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			rep := checker.Check(ctx, d)
			cancel()
			reports = append(reports, rep)
			switch rep.Overall {
			case StReady:
			case StError:
				code = max(code, 2)
			default:
				code = max(code, 1)
			}
		}
	}

	switch *format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(reports)
	case "markdown", "md":
		writeMarkdown(os.Stdout, reports)
	default:
		for _, r := range reports {
			writeText(os.Stdout, r)
		}
	}
	return code
}

func sortedFacts(f map[string]string) []string {
	order := []string{"Key exchange", "TLS version", "Cipher", "Certificate key", "Certificate signed with",
		"Certificate valid", "Certificate expires", "Provider", "DNSSEC", "Algorithm", "Chain of trust", "Name servers"}
	rank := func(k string) int {
		for i, o := range order {
			if o == k {
				return i
			}
		}
		return len(order)
	}
	keys := make([]string, 0, len(f))
	for k := range f {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return rank(keys[i]) < rank(keys[j]) })
	return keys
}

func writeText(w io.Writer, r *Report) {
	fmt.Fprintf(w, "\n%s  %s — %s\n   %s\n", icon[r.Overall], r.Domain, words[r.Overall], r.Headline)
	for _, s := range r.Sections {
		fmt.Fprintf(w, "\n  %s %s: %s\n", icon[s.Status], s.Title, words[s.Status])
		for _, it := range s.Items {
			fmt.Fprintf(w, "     %s %s\n       %s\n", icon[it.Status], it.Target, it.Summary)
			for _, k := range sortedFacts(it.Facts) {
				fmt.Fprintf(w, "       %-24s %s\n", k+":", it.Facts[k])
			}
		}
	}
	fmt.Fprintln(w)
}

func writeMarkdown(w io.Writer, reports []*Report) {
	fmt.Fprintln(w, "## Post-quantum readiness")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Domain | Overall | Website | Email | DNS |")
	fmt.Fprintln(w, "|---|---|---|---|---|")
	for _, r := range reports {
		cells := []string{r.Domain, icon[r.Overall] + " " + words[r.Overall]}
		for _, s := range r.Sections {
			cells = append(cells, icon[s.Status]+" "+words[s.Status])
		}
		fmt.Fprintf(w, "| %s |\n", strings.Join(cells, " | "))
	}
	for _, r := range reports {
		fmt.Fprintf(w, "\n### %s\n\n%s\n", r.Domain, r.Headline)
		for _, s := range r.Sections {
			fmt.Fprintf(w, "\n**%s** — %s %s\n\n", s.Title, icon[s.Status], words[s.Status])
			for _, it := range s.Items {
				fmt.Fprintf(w, "- `%s` %s %s\n", it.Target, icon[it.Status], it.Summary)
				for _, k := range sortedFacts(it.Facts) {
					fmt.Fprintf(w, "  - %s: %s\n", k, it.Facts[k])
				}
			}
		}
	}
	fmt.Fprintf(w, "\n_Checked %s UTC_\n", time.Now().UTC().Format("2006-01-02 15:04"))
}
