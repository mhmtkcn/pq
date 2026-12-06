// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

// `pq leaderboard` checks a list of popular sites (by default the top of
// the Tranco research list) and writes a summary the website shows at
// /leaderboard.html. It is meant to run weekly, slowly: a few sites at a
// time, web, mail and DNS only, with the per-server connection cap on.

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// leaderboardFile keeps the weekly scan in memory for the website and reads
// it again when the file changes.
type leaderboardFile struct {
	path string
	mu   sync.Mutex
	mod  time.Time
	lb   *Leaderboard
	json map[string][]byte // what /api/leaderboard sends, by language
}

// load returns the scan and when it was written; nil when there is no
// usable scan yet. Each entry gets its region, and the scan the regions and
// countries it covers, so pages need no geography of their own.
func (f *leaderboardFile) load() (*Leaderboard, time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loadLocked()
}

func (f *leaderboardFile) loadLocked() (*Leaderboard, time.Time) {
	st, err := os.Stat(f.path)
	if err != nil || st.ModTime().Equal(f.mod) {
		return f.lb, f.mod
	}
	b, err := os.ReadFile(f.path)
	var lb Leaderboard
	if err != nil || json.Unmarshal(b, &lb) != nil {
		return f.lb, f.mod
	}
	seen := map[string]bool{}
	for i, e := range lb.Entries {
		if e.Country == "" { // scans made before a country was known
			e.Country = countryOf(e.Domain)
			lb.Entries[i].Country = e.Country
		}
		c, ok := countries[e.Country]
		if !ok {
			continue
		}
		lb.Entries[i].Region = c.Region
		if !seen[e.Country] {
			seen[e.Country] = true
			lb.Countries = append(lb.Countries, Place{e.Country, c.Name, c.Region})
		}
	}
	for _, r := range regionNames {
		lb.Regions = append(lb.Regions, Place{ID: r.ID, Name: r.Name})
	}
	f.lb, f.mod, f.json = &lb, st.ModTime(), map[string][]byte{}
	return f.lb, f.mod
}

// render returns the scan as JSON with each site's top fix in lang.
func (f *leaderboardFile) render(lang string) ([]byte, time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	lb, mod := f.loadLocked()
	if lb == nil {
		return nil, mod
	}
	if !slices.Contains(languages, lang) {
		lang = "en"
	}
	if f.json[lang] == nil {
		out := *lb
		out.Entries = slices.Clone(lb.Entries)
		for i := range out.Entries {
			out.Entries[i].TopFix = T(lang, out.Entries[i].TopFix)
		}
		f.json[lang], _ = json.Marshal(out)
	}
	return f.json[lang], mod
}

// Place is a region or country the scan covers.
type Place struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Region string `json:"region,omitempty"`
}

// LeaderEntry is one site on the leaderboard.
type LeaderEntry struct {
	Rank    int    `json:"rank"`
	Domain  string `json:"domain"`
	Score   int    `json:"score"`
	Grade   string `json:"grade"`
	Overall string `json:"overall"`
	Web     string `json:"web"`
	HTTP3   string `json:"http3,omitempty"`
	Mail    string `json:"mail"`
	TopFix  string `json:"top_fix,omitempty"`
	Sector  string `json:"sector,omitempty"`
	Country string `json:"country,omitempty"`
	Region  string `json:"region,omitempty"` // filled in when the website loads the scan
}

// Leaderboard is the file the website reads.
type Leaderboard struct {
	Generated time.Time      `json:"generated"`
	Source    string         `json:"source"`
	Listed    int            `json:"listed"`
	Tested    int            `json:"tested"`
	Overall   map[string]int `json:"overall"`
	Grades    map[string]int `json:"grades"`
	WebPQ     int            `json:"web_pq"`  // sites whose website uses ML-KEM
	MailPQ    int            `json:"mail_pq"` // of sites with mail, how many use ML-KEM
	MailSites int            `json:"mail_sites"`
	Entries   []LeaderEntry  `json:"entries"`
	// Filled in when the website loads the scan.
	Regions   []Place `json:"regions,omitempty"`
	Countries []Place `json:"countries,omitempty"`
}

// trancoTop downloads the top n domains of the latest Tranco list
// (https://tranco-list.eu), a ranking built for research use.
func trancoTop(ctx context.Context, n int) ([]string, string, error) {
	cl := &http.Client{Timeout: 60 * time.Second}
	get := func(u string) ([]byte, error) {
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		req.Header.Set("User-Agent", "pq-leaderboard (+https://github.com/mhmtkcn/pq)")
		resp, err := cl.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("%s answered %s", u, resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	}
	b, err := get("https://tranco-list.eu/api/lists/date/latest")
	if err != nil {
		return nil, "", err
	}
	var meta struct {
		ListID string `json:"list_id"`
	}
	if json.Unmarshal(b, &meta) != nil || meta.ListID == "" {
		return nil, "", errors.New("unexpected answer from the Tranco API")
	}
	b, err = get("https://tranco-list.eu/download/" + meta.ListID + "/" + strconv.Itoa(n))
	if err != nil {
		return nil, "", err
	}
	rows, err := csv.NewReader(strings.NewReader(string(b))).ReadAll()
	if err != nil {
		return nil, "", err
	}
	var out []string
	for _, r := range rows {
		if len(r) == 2 {
			out = append(out, r[1])
		}
	}
	return out, "Tranco list " + meta.ListID, nil
}

func readList(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.LastIndex(line, ","); i >= 0 { // "rank,domain" CSV
			line = line[i+1:]
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

func summarize(rank int, r *Report) LeaderEntry {
	e := LeaderEntry{Rank: rank, Domain: r.Domain, Score: r.Score.Value, Grade: r.Score.Grade, Overall: r.Overall, Web: StNA, Mail: StNA, Sector: r.Sector, Country: r.Country}
	for _, s := range r.Sections {
		switch s.ID {
		case "web":
			e.Web = s.Status
			for _, it := range s.Items {
				if v := it.Facts["HTTP/3 (QUIC)"]; v != "" && e.HTTP3 == "" {
					e.HTTP3 = strings.SplitN(v, ":", 2)[0]
				}
			}
		case "mail":
			e.Mail = s.Status
		}
	}
	if len(r.Actions) > 0 {
		// the short business title, which the website can translate
		if e.TopFix = r.Actions[0].Title; e.TopFix == "" {
			e.TopFix = strings.SplitN(r.Actions[0].Text, ". ", 2)[0]
		}
	}
	return e
}

// runLeaderboard implements `pq leaderboard`.
func runLeaderboard(args []string) int {
	fs := flag.NewFlagSet("leaderboard", flag.ExitOnError)
	top := fs.Int("top", 1000, "how many sites from the top of the Tranco list")
	list := fs.String("list", "", "read domains from this file instead (one per line, or rank,domain CSV)")
	out := fs.String("out", "leaderboard.json", "where to write the result")
	conc := fs.Int("concurrency", 3, "sites checked at the same time")
	industry := fs.Bool("industry", true, "also check the banks, insurers and healthcare organisations in sectors.txt and the organisations per country in countries.txt, so those sectors and countries have peers")
	perSite := fs.Duration("timeout", 40*time.Second, "time limit per site")
	fs.Parse(args)

	ctx := context.Background()
	var domains []string
	var source string
	var err error
	if *list != "" {
		domains, err = readList(*list)
		source = filepath.Base(*list)
	} else {
		domains, source, err = trancoTop(ctx, *top)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "leaderboard:", err)
		return 2
	}
	popular := len(domains) // entries after this are industry sites, ranked 0
	if *industry {
		seen := map[string]bool{}
		for _, d := range domains {
			seen[strings.ToLower(d)] = true
		}
		n := 0
		for _, d := range industrySites {
			if !seen[d] {
				domains = append(domains, d)
				seen[d] = true
				n++
			}
		}
		m := 0
		for _, d := range countrySites {
			if !seen[d] {
				domains = append(domains, d)
				seen[d] = true
				m++
			}
		}
		source += fmt.Sprintf(" + %d industry sites + %d sites by country", n, m)
	}
	checker := NewChecker(true)
	checker.LimitTargets(20) // gentle: big sites share CDNs
	opt := Options{SkipThirdParty: true}
	lb := Leaderboard{Generated: time.Now().UTC(), Source: source, Listed: len(domains), Overall: map[string]int{}, Grades: map[string]int{}}
	var mu sync.Mutex
	sem := make(chan struct{}, max(1, *conc))
	var wg sync.WaitGroup
	start := time.Now()
	for i, raw := range domains {
		d, ok := normalizeDomain(raw)
		if !ok {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(rank int, d string) {
			defer wg.Done()
			defer func() { <-sem }()
			c, cancel := context.WithTimeout(ctx, *perSite)
			r := checker.Check(c, d, opt)
			cancel()
			mu.Lock()
			defer mu.Unlock()
			if rank > 0 && rank%50 == 0 {
				fmt.Fprintf(os.Stderr, "%d/%d checked (%s)\n", rank, len(domains), time.Since(start).Round(time.Second))
			}
			// Infrastructure names (CDN and API hosts) have no website: leave them out.
			if r.Overall == StError || r.Sections[0].Status == StNA || r.Sections[0].Status == StError {
				return
			}
			e := summarize(rank, r)
			lb.Entries = append(lb.Entries, e)
			lb.Overall[e.Overall]++
			lb.Grades[e.Grade]++
			if e.Web == StReady {
				lb.WebPQ++
			}
			if e.Mail != StNA && e.Mail != StError {
				lb.MailSites++
				if e.Mail == StReady {
					lb.MailPQ++
				}
			}
		}(map[bool]int{true: i + 1, false: 0}[i < popular], d)
	}
	wg.Wait()
	sort.Slice(lb.Entries, func(i, j int) bool {
		a, b := lb.Entries[i], lb.Entries[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.Rank < b.Rank
	})
	lb.Tested = len(lb.Entries)
	b, _ := json.Marshal(lb)
	tmp := *out + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "leaderboard:", err)
		return 2
	}
	if err := os.Rename(tmp, *out); err != nil {
		fmt.Fprintln(os.Stderr, "leaderboard:", err)
		return 2
	}
	fmt.Fprintf(os.Stderr, "leaderboard: %d sites with a website, written to %s in %s\n", lb.Tested, *out, time.Since(start).Round(time.Second))
	return 0
}
