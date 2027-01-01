// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

var icon = map[string]string{
	StReady: "✅", StPartial: "🟡", StNotReady: "❌", StWaiting: "⏳", StNA: "➖", StError: "⚠️", StSkipped: "➖",
}

var words = map[string]string{
	StReady: "Ready", StPartial: "Partly ready", StNotReady: "Not ready",
	StWaiting: "Waiting on standards", StNA: "Not present", StError: "Couldn't check", StSkipped: "Not reachable — skipped",
}

// runCheck implements `pq check [flags] domain...`.
// Exit code: 0 all ready, 1 at least one domain not fully ready, 2 bad input
// or nothing reachable, 3 a score dropped (with -state and -alert-drop).
func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	format := fs.String("format", "text", "output format: text, markdown, json, csv or cbom (CycloneDX 1.6)")
	subs := fs.Bool("subdomains", true, "also test subdomains found in Certificate Transparency logs")
	third := fs.Bool("thirdparty", true, "also test the outside hosts the homepage loads scripts and assets from")
	extended := fs.Bool("extended", false, "also probe SSH (22), email-client ports and DNS over TLS on the name servers")
	ntsHost := fs.String("nts", "", "also test this host as an NTS time server")
	resolver := fs.String("resolver", "", "also test this host as a DoT/DoH resolver")
	timeout := fs.Duration("timeout", 45*time.Second, "time limit per domain")
	statePath := fs.String("state", "", "remember scores in this file and compare with the last run")
	alertDrop := fs.Int("alert-drop", 0, "with -state: alert (exit code 3) when a score falls by at least this many points")
	webhook := fs.String("webhook", os.Getenv("PQ_WEBHOOK"), "with -alert-drop: also post alerts to this Slack/Teams/Chat webhook URL (or env PQ_WEBHOOK)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pq check [-format text|markdown|json|csv] [-extended] [-subdomains=false] [-thirdparty=false] [-nts host] [-resolver host] domain [domain...]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() == 0 {
		fs.Usage()
		return 2
	}

	checker := NewChecker(true)
	opt := Options{Subdomains: *subs, Extended: *extended, SkipThirdParty: !*third}
	if *ntsHost != "" {
		h, ok := normalizeDomain(*ntsHost)
		if !ok {
			fmt.Fprintln(os.Stderr, "-nts: not a host name")
			return 2
		}
		opt.NTSHost = h
	}
	if *resolver != "" {
		h, ok := normalizeDomain(*resolver)
		if !ok {
			fmt.Fprintln(os.Stderr, "-resolver: not a host name")
			return 2
		}
		opt.Resolver = h
	}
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
			if checker.missing(ctx, d) {
				cancel()
				fmt.Fprintf(os.Stderr, "%s: this domain doesn't exist; check the spelling\n", d)
				code = max(code, 2)
				continue
			}
			rep := checker.Check(ctx, d, opt)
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

	if *statePath != "" {
		st := loadState(*statePath)
		drops := scoreDrops(st, reports, max(1, *alertDrop))
		if err := st.save(*statePath); err != nil {
			fmt.Fprintln(os.Stderr, "saving -state:", err)
		}
		if *alertDrop > 0 && len(drops) > 0 {
			for _, m := range drops {
				fmt.Fprintln(os.Stderr, "ALERT:", m)
			}
			if *webhook != "" {
				if err := postWebhook(*webhook, drops); err != nil {
					fmt.Fprintln(os.Stderr, "webhook:", err)
				}
			}
			code = 3
		}
	}

	switch *format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(reports)
	case "cbom":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if len(reports) == 1 {
			enc.Encode(BuildCBOM(reports[0]))
		} else {
			var all []CBOM
			for _, r := range reports {
				all = append(all, BuildCBOM(r))
			}
			enc.Encode(all)
		}
	case "markdown", "md":
		writeMarkdown(os.Stdout, reports)
	case "csv":
		writeCSV(os.Stdout, reports)
	default:
		for _, r := range reports {
			writeText(os.Stdout, r)
		}
	}
	return code
}

func sortedFacts(f map[string]string) []string {
	order := factOrder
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

func (s Score) display() string {
	if s.Incomplete {
		return "Incomplete"
	}
	return fmt.Sprintf("%d/100 (%s)", s.Value, s.Grade)
}

func writeText(w io.Writer, r *Report) {
	fmt.Fprintf(w, "\n%s  %s — %s — score %s\n   %s\n", icon[r.Overall], r.Domain, words[r.Overall], r.Score.display(), r.Headline)
	for _, wn := range r.Warnings {
		fmt.Fprintf(w, "   ⚠️  %s\n", wn)
	}
	if len(r.Score.Breakdown) > 0 {
		fmt.Fprintf(w, "\n  Score breakdown\n")
		for _, p := range r.Score.Breakdown {
			fmt.Fprintf(w, "     %-28s %5.1f / %-3.0f %s\n", p.Name, p.Points, p.Max, p.Note)
		}
	}
	if len(r.Actions) > 0 {
		fmt.Fprintf(w, "\n  What to fix first")
		if r.Projected != nil && r.Projected.Value > r.Score.Value {
			fmt.Fprintf(w, " (fix these %d → %d/100, %s)", r.Projected.Fixes, r.Projected.Value, r.Projected.Grade)
		}
		fmt.Fprintln(w)
		for i, a := range r.Actions {
			pts := "no score change"
			if a.Points > 0 {
				pts = fmt.Sprintf("+%.0f", math.Max(1, math.Round(a.Points)))
			}
			var where []string
			for _, t := range a.Targets {
				where = append(where, t.Target)
			}
			fmt.Fprintf(w, "     %d. [%s] %s\n        (%s)\n", i+1, pts, a.Text, strings.Join(where, ", "))
		}
	}
	if len(r.Deadlines) > 0 {
		fmt.Fprintf(w, "\n  Deadlines\n")
		mark := map[string]string{"ok": "✅", "risk": "⏰", "past": "❌", "waiting": "⏳"}
		for _, d := range r.Deadlines {
			var ms []string
			for _, m := range d.Milestones {
				ms = append(ms, m.Date+" "+m.What+" ("+m.Source+")")
			}
			fmt.Fprintf(w, "     %s %s: %s\n        %s\n", mark[d.Status], d.Title, d.Finding, strings.Join(ms, "; "))
		}
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "   ℹ️  %s\n", n)
	}
	for _, s := range r.Sections {
		fmt.Fprintf(w, "\n  %s %s: %s\n", icon[s.Status], s.Title, words[s.Status])
		for _, it := range s.Items {
			fmt.Fprintf(w, "     %s %s\n       %s\n", icon[it.Status], it.Target, it.Summary)
			for _, k := range sortedFacts(it.Facts) {
				fmt.Fprintf(w, "       %-24s %s\n", k+":", it.Facts[k])
			}
			for _, f := range it.Fix {
				if f != dnssecNoAction {
					fmt.Fprintf(w, "       → %s\n", f)
				}
			}
		}
	}
	fmt.Fprintln(w)
}

// mdText keeps text from a tested server from becoming a link, an image or
// HTML in a markdown report.
var mdText = strings.NewReplacer(`\`, `\\`, "`", "\\`", "[", `\[`, "]", `\]`, "<", "&lt;", ">", "&gt;")

// mdFix does the same for advice, which can name a certificate from the
// server, but keeps our own `code` marks.
var mdFix = strings.NewReplacer("[", `\[`, "]", `\]`, "<", "&lt;")

func writeMarkdown(w io.Writer, reports []*Report) {
	fmt.Fprintln(w, "## Post-quantum readiness")
	fmt.Fprintln(w)
	cols := sectionColumns(reports)
	head := []string{"Domain", "Score", "Overall"}
	for _, c := range cols {
		head = append(head, c.title)
	}
	fmt.Fprintf(w, "| %s |\n|%s\n", strings.Join(head, " | "), strings.Repeat("---|", len(head)))
	for _, r := range reports {
		cells := []string{r.Domain, r.Score.display(), icon[r.Overall] + " " + words[r.Overall]}
		for _, c := range cols {
			st := StNA
			for _, s := range r.Sections {
				if s.ID == c.id {
					st = s.Status
				}
			}
			cells = append(cells, icon[st]+" "+words[st])
		}
		fmt.Fprintf(w, "| %s |\n", strings.Join(cells, " | "))
	}
	for _, r := range reports {
		fmt.Fprintf(w, "\n### %s — %s\n\n%s\n", r.Domain, r.Score.display(), r.Headline)
		if len(r.Score.Breakdown) > 0 {
			fmt.Fprintf(w, "\n| Score part | Points | Note |\n|---|---|---|\n")
			for _, p := range r.Score.Breakdown {
				fmt.Fprintf(w, "| %s | %.1f / %.0f | %s |\n", p.Name, p.Points, p.Max, p.Note)
			}
		}
		for _, wn := range r.Warnings {
			fmt.Fprintf(w, "\n> ⚠️ %s\n", wn)
		}
		for _, s := range r.Sections {
			fmt.Fprintf(w, "\n**%s** — %s %s\n\n", s.Title, icon[s.Status], words[s.Status])
			for _, it := range s.Items {
				fmt.Fprintf(w, "- `%s` %s %s\n", it.Target, icon[it.Status], mdText.Replace(it.Summary))
				for _, k := range sortedFacts(it.Facts) {
					fmt.Fprintf(w, "  - %s: %s\n", k, mdText.Replace(it.Facts[k]))
				}
				for _, f := range it.Fix {
					fmt.Fprintf(w, "  - **Fix:** %s\n", mdFix.Replace(f))
				}
			}
		}
	}
	fmt.Fprintf(w, "\n_Checked %s UTC_\n", time.Now().UTC().Format("2006-01-02 15:04"))
}

// factOrder is the order facts are shown in, here and in the web page.
var factOrder = []string{"Key exchange", "TLS version", "Cipher", "CNSA 2.0 (ML-KEM-1024)", "Old TLS (1.0/1.1)", "HSTS",
	"TLS handled by", "Server", "Certificate key", "Certificate signed with", "Certificate valid", "Certificate expires",
	"Provider", "MTA-STS", "DANE (TLSA)", "Zone", "DNSSEC", "Algorithm", "Smallest RSA key", "Denial of existence", "Chain of trust", "Name servers"}

type column struct{ id, title string }

func sectionColumns(reports []*Report) []column {
	var cols []column
	seen := map[string]bool{}
	for _, r := range reports {
		for _, s := range r.Sections {
			if !seen[s.ID] {
				seen[s.ID] = true
				cols = append(cols, column{s.ID, s.Title})
			}
		}
	}
	return cols
}

// writeCSV writes one row per tested endpoint, for spreadsheets and bulk runs.
func writeCSV(w io.Writer, reports []*Report) {
	cw := csv.NewWriter(w)
	cw.Write([]string{"domain", "score", "grade", "overall", "section", "target", "status", "key_exchange", "summary", "fix"})
	for _, r := range reports {
		for _, s := range r.Sections {
			for _, it := range s.Items {
				value := strconv.Itoa(r.Score.Value)
				if r.Score.Incomplete {
					value = ""
				}
				cw.Write([]string{r.Domain, value, r.Score.Grade, r.Overall, s.ID, it.Target, it.Status, it.Facts["Key exchange"], it.Summary, strings.Join(it.Fix, " | ")})
			}
		}
	}
	cw.Flush()
}
