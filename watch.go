// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

// Weekly email monitoring: someone asks to watch a domain, confirms by
// email (double opt-in), and gets a message when its score changes. It is
// off unless an outgoing mail server is configured with -smtp-host.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	watchPerEmail  = 5
	watchMax       = 2000
	watchEvery     = 7 * 24 * time.Hour
	watchUnconfirm = 48 * time.Hour // unconfirmed requests expire
	watchMinChange = 3              // points; a grade change always counts
)

// Watch is one person watching one domain.
type Watch struct {
	Email     string    `json:"email"`
	Domain    string    `json:"domain"`
	Token     string    `json:"token"`
	Confirmed bool      `json:"confirmed"`
	Created   time.Time `json:"created"`
	LastCheck time.Time `json:"last_check,omitempty"`
	LastScore int       `json:"last_score"`
	LastGrade string    `json:"last_grade,omitempty"`
}

// Mailer sends plain-text email through an SMTP server.
type Mailer struct {
	Host, User, Pass, From string // Host is host:port
}

func (m *Mailer) enabled() bool { return m != nil && m.Host != "" && m.From != "" }

// send delivers one message. Port 465 uses TLS from the start; anything
// else uses STARTTLS, which net/smtp requires before it sends a password.
func (m *Mailer) send(to, subject, body, unsubscribe string) error {
	if strings.ContainsAny(to+subject, "\r\n") {
		return errors.New("bad header")
	}
	host, port, err := net.SplitHostPort(m.Host)
	if err != nil {
		return err
	}
	from, _ := mail.ParseAddress(m.From)
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\nAuto-Submitted: auto-generated\r\n",
		m.From, to, mimeWord(subject), time.Now().Format(time.RFC1123Z))
	if unsubscribe != "" {
		fmt.Fprintf(&b, "List-Unsubscribe: <%s>\r\n", unsubscribe)
	}
	b.WriteString("\r\n")
	b.WriteString(strings.ReplaceAll(body, "\n", "\r\n"))
	var auth smtp.Auth
	if m.User != "" {
		auth = smtp.PlainAuth("", m.User, m.Pass, host)
	}
	if port != "465" {
		return smtp.SendMail(m.Host, auth, from.Address, []string{to}, []byte(b.String()))
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 20 * time.Second}, "tcp", m.Host, &tls.Config{ServerName: host})
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte(b.String())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// mimeWord encodes a header value that isn't plain ASCII.
func mimeWord(s string) string {
	for _, r := range s {
		if r > 126 {
			return "=?utf-8?q?" + strings.NewReplacer("=", "=3D", "?", "=3F", "_", "=5F", " ", "_").Replace(qp(s)) + "?="
		}
	}
	return s
}

func qp(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c > 126 {
			fmt.Fprintf(&b, "=%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

type watchStore struct {
	mu     sync.Mutex
	path   string
	List   []*Watch `json:"watches"`
	mailer *Mailer
	public string // https://pq.example.com
}

func openWatches(dir string, m *Mailer, public string) *watchStore {
	s := &watchStore{mailer: m, public: strings.TrimRight(public, "/")}
	if dir == "" {
		return s
	}
	s.path = filepath.Join(dir, "watches.json")
	if b, err := os.ReadFile(s.path); err == nil {
		json.Unmarshal(b, s)
	}
	return s
}

func (s *watchStore) enabled() bool { return s.mailer.enabled() && s.path != "" && s.public != "" }

func (s *watchStore) saveLocked() error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func newToken() string {
	b := make([]byte, 18)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// request records an unconfirmed watch and emails the confirmation link.
// The answer is the same whether or not the address is already watching,
// so the form can't be used to find out who watches what.
func (s *watchStore) request(email, domain string) error {
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Name != "" || strings.ContainsAny(addr.Address, "\r\n<>") || len(addr.Address) > 254 {
		return errors.New("That doesn't look like an email address.")
	}
	email = strings.ToLower(addr.Address)
	s.mu.Lock()
	now := time.Now()
	// drop expired, unconfirmed requests
	kept := s.List[:0]
	for _, w := range s.List {
		if w.Confirmed || now.Sub(w.Created) < watchUnconfirm {
			kept = append(kept, w)
		}
	}
	s.List = kept
	n := 0
	var existing *Watch
	for _, w := range s.List {
		if w.Email == email {
			n++
			if w.Domain == domain {
				existing = w
			}
		}
	}
	if existing != nil {
		s.mu.Unlock()
		return nil // already watching or already asked: say nothing new
	}
	if n >= watchPerEmail {
		s.mu.Unlock()
		return fmt.Errorf("One address can watch up to %d domains.", watchPerEmail)
	}
	if len(s.List) >= watchMax {
		s.mu.Unlock()
		return errors.New("Monitoring is full right now. Please try again later.")
	}
	w := &Watch{Email: email, Domain: domain, Token: newToken(), Created: now.UTC()}
	s.List = append(s.List, w)
	err = s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return errors.New("Couldn't save the request.")
	}
	link := s.public + "/watch.html?confirm=" + w.Token
	body := fmt.Sprintf(`Someone (hopefully you) asked PQ Ready to watch %s and email this address when its post-quantum readiness score changes.

Confirm here:
%s

We check once a week and only write when something changes. If you didn't ask for this, ignore this email and nothing will happen; the request expires in two days.

PQ Ready, %s
`, domain, link, s.public)
	if err := s.mailer.send(email, "Confirm: watch "+domain+" for post-quantum changes", body, ""); err != nil {
		return errors.New("Couldn't send the confirmation email. Please try again later.")
	}
	return nil
}

func (s *watchStore) find(token string) *Watch {
	if len(token) != 36 {
		return nil
	}
	for _, w := range s.List {
		if w.Token == token {
			return w
		}
	}
	return nil
}

// confirm activates a watch and records the starting score, if known.
func (s *watchStore) confirm(token string, baseline *Report) (*Watch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.find(token)
	if w == nil {
		return nil, errors.New("This link has expired or was already used to stop the alerts.")
	}
	if !w.Confirmed {
		w.Confirmed = true
		if baseline != nil && baseline.Domain == w.Domain && baseline.Overall != StError {
			w.LastScore, w.LastGrade, w.LastCheck = baseline.Score.Value, baseline.Score.Grade, baseline.CheckedAt
		}
		s.saveLocked()
	}
	cp := *w
	return &cp, nil
}

func (s *watchStore) stop(token string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, w := range s.List {
		if w.Token == token && len(token) == 36 {
			s.List = append(s.List[:i], s.List[i+1:]...)
			s.saveLocked()
			return w.Domain, nil
		}
	}
	return "", errors.New("Nothing to stop: these alerts are already off.")
}

// due returns the domains to re-check now and the watches on each.
func (s *watchStore) due(now time.Time) map[string][]*Watch {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]*Watch{}
	for _, w := range s.List {
		if w.Confirmed && now.Sub(w.LastCheck) >= watchEvery {
			out[w.Domain] = append(out[w.Domain], w)
		}
	}
	return out
}

// changeMail is the alert text, or "" when the change is too small to
// write about. A first result (no score yet) is recorded silently.
func changeMail(w *Watch, r *Report, public string) (subject, body string) {
	if w.LastCheck.IsZero() || r.Overall == StError {
		return "", ""
	}
	d := r.Score.Value - w.LastScore
	if r.Score.Grade == w.LastGrade && d < watchMinChange && -d < watchMinChange {
		return "", ""
	}
	dir := "rose"
	if d < 0 {
		dir = "dropped"
	}
	subject = fmt.Sprintf("%s: post-quantum score %s from %d to %d", w.Domain, dir, w.LastScore, r.Score.Value)
	var b strings.Builder
	fmt.Fprintf(&b, "%s scored %d/100 (%s) in this week's check, %s from %d/100 (%s) on %s.\n\n",
		w.Domain, r.Score.Value, r.Score.Grade, map[bool]string{true: "down", false: "up"}[d < 0], w.LastScore, w.LastGrade, w.LastCheck.Format("2 Jan 2006"))
	b.WriteString(r.Summary.Headline + "\n")
	if len(r.Actions) > 0 {
		b.WriteString("\nWhat to fix first:\n")
		for i, a := range r.Actions {
			if i == 3 {
				break
			}
			fmt.Fprintf(&b, "- %s\n", strings.SplitN(a.Text, ". ", 2)[0])
		}
	}
	fmt.Fprintf(&b, "\nFull report: %s/?d=%s\n\nStop these emails: %s/watch.html?stop=%s\n", public, w.Domain, public, w.Token)
	return subject, b.String()
}

// run re-checks watched domains, one at a time, and writes when a score
// changes. It wakes every hour; each domain is checked at most weekly.
func (s *watchStore) run(check func(ctx context.Context, d string) *Report) {
	if !s.enabled() {
		return
	}
	for {
		for d, ws := range s.due(time.Now()) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			r := check(ctx, d)
			cancel()
			s.mu.Lock()
			for _, w := range ws {
				subj, body := changeMail(w, r, s.public)
				if subj != "" {
					w2 := *w
					go func() {
						if err := s.mailer.send(w2.Email, subj, body, s.public+"/watch.html?stop="+w2.Token); err != nil {
							fmt.Fprintln(os.Stderr, "watch: email:", err)
						}
					}()
				}
				if r.Overall != StError {
					w.LastScore, w.LastGrade = r.Score.Value, r.Score.Grade
				}
				w.LastCheck = time.Now().UTC()
			}
			s.saveLocked()
			s.mu.Unlock()
			time.Sleep(20 * time.Second) // gentle
		}
		time.Sleep(time.Hour)
	}
}

// SectorStat summarizes one sector of the leaderboard.
type SectorStat struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Sites  int    `json:"sites"`
	Median int    `json:"median"`
	WebPQ  int    `json:"web_pq"` // percent of sites whose website uses ML-KEM
}

// Benchmark places a score among the sites on the leaderboard, overall or
// within one sector.
type Benchmark struct {
	Score      int          `json:"score"`
	Percentile int          `json:"percentile"` // share of sites this score beats
	Median     int          `json:"median"`
	TopQuarter int          `json:"top_quarter"` // score needed for the top 25%
	Sites      int          `json:"sites"`
	Sector     string       `json:"sector,omitempty"` // empty when compared with all sites
	SectorName string       `json:"sector_name,omitempty"`
	WebPQ      int          `json:"web_pq"`
	Sectors    []SectorStat `json:"sectors"`
	Region     string       `json:"region,omitempty"` // LATAM or a country code; empty for the whole list
	RegionName string       `json:"region_name,omitempty"`
	Regions    []SectorStat `json:"regions"`
	Source     string       `json:"source"`
	Generated  string       `json:"generated"`
}

const sectorMinSites = 8 // fewer than this and the comparison means little

// benchmark places score among the leaderboard sites: optionally only
// those in a region (LATAM or a country code), and within that a sector.
// A filter with fewer than sectorMinSites sites is dropped.
func benchmark(lb *Leaderboard, score int, sector, region string) Benchmark {
	b := Benchmark{Score: score, Source: lb.Source, Generated: lb.Generated.Format("2006-01-02")}
	stat := func(es []LeaderEntry) (median, top, webpq int) {
		scores := make([]int, 0, len(es))
		pq := 0
		for _, e := range es {
			scores = append(scores, e.Score)
			if e.Web == StReady {
				pq++
			}
		}
		sort.Ints(scores)
		return scores[len(scores)/2], scores[len(scores)*3/4], pq * 100 / len(es)
	}
	// regions: Latin America as a whole, then each country with enough sites
	byCountry := map[string][]LeaderEntry{}
	var la []LeaderEntry
	for _, e := range lb.Entries {
		if e.Country != "" {
			byCountry[e.Country] = append(byCountry[e.Country], e)
			if latam[e.Country] {
				la = append(la, e)
			}
		}
	}
	if len(la) >= sectorMinSites {
		m, _, w := stat(la)
		b.Regions = append(b.Regions, SectorStat{"LATAM", "Latin America", len(la), m, w})
	}
	var codes []string
	for c := range byCountry {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	for _, c := range codes {
		if es := byCountry[c]; len(es) >= sectorMinSites {
			m, _, w := stat(es)
			b.Regions = append(b.Regions, SectorStat{c, countryNames[c], len(es), m, w})
		}
	}
	pool := lb.Entries
	region = strings.ToUpper(region)
	if region == "LATAM" && len(la) >= sectorMinSites {
		pool, b.Region, b.RegionName = la, "LATAM", "Latin America"
	} else if es := byCountry[region]; region != "" && len(es) >= sectorMinSites {
		pool, b.Region, b.RegionName = es, region, countryNames[region]
	}
	by := map[string][]LeaderEntry{}
	for _, e := range pool {
		s := e.Sector
		if s == "" {
			s = "other"
		}
		by[s] = append(by[s], e)
	}
	for _, sn := range sectorNames {
		if es := by[sn.ID]; len(es) >= sectorMinSites && sn.ID != "other" {
			m, _, w := stat(es)
			b.Sectors = append(b.Sectors, SectorStat{sn.ID, sn.Name, len(es), m, w})
		}
	}
	if es := by[sector]; sector != "" && sector != "other" && len(es) >= sectorMinSites {
		pool, b.Sector, b.SectorName = es, sector, sectorName(sector)
	}
	b.Sites = len(pool)
	if b.Sites == 0 {
		return b
	}
	below, equal := 0, 0
	for _, e := range pool {
		if e.Score < score {
			below++
		} else if e.Score == score {
			equal++
		}
	}
	// midrank: ties count as half
	b.Percentile = int((float64(below) + float64(equal)/2) / float64(b.Sites) * 100)
	b.Median, b.TopQuarter, b.WebPQ = stat(pool)
	return b
}
