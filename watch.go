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
	"log"
	"maps"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	watchPerEmail        = 5
	watchMax             = 2000
	watchInvitesHourly   = 60
	watchInvitesPerEmail = 5
	watchEvery           = 7 * 24 * time.Hour
	watchUnconfirm       = 48 * time.Hour // unconfirmed requests expire
	watchMinChange       = 3              // points; a grade change always counts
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
	Lang      string    `json:"lang,omitempty"` // language of the emails; English when empty
	// Told once that Chrome and Edge will stop trusting the site's chain.
	P256Warned bool `json:"p256_warned,omitempty"`
}

// mailText is the wording of the emails in one language. The formats take
// their values by position so each language can order them naturally.
type mailText struct {
	confirmSubject string // domain
	confirmBody    string // domain, confirm link, site address
	rose, dropped  string // domain, old score, new score
	up, down       string // domain, score, grade, old score, old grade, date
	fixFirst       string
	footer         string // report link, stop link
	p256Subject    string // domain
}

var mailTexts = map[string]mailText{
	"en": {
		"Confirm: watch %s for post-quantum changes",
		"Someone (hopefully you) asked PQ Ready to watch %[1]s and email this address when its post-quantum readiness score changes.\n\nConfirm here:\n%[2]s\n\nWe check once a week and only write when something changes. If you didn't ask for this, ignore this email and nothing will happen; the request expires in two days.\n\nPQ Ready, %[3]s\n",
		"%s: post-quantum score rose from %d to %d", "%s: post-quantum score dropped from %d to %d",
		"%[1]s scored %[2]d/100 (%[3]s) in this week's check, up from %[4]d/100 (%[5]s) on %[6]s.",
		"%[1]s scored %[2]d/100 (%[3]s) in this week's check, down from %[4]d/100 (%[5]s) on %[6]s.",
		"What to fix first:",
		"Full report: %[1]s\n\nStop these emails: %[2]s\n",
		"%s: Chrome and Edge will block its certificate on 15 March 2027",
	},
	"pt": {
		"Confirme: acompanhar %s na preparação pós-quântica",
		"Alguém (esperamos que você) pediu ao PQ Ready para acompanhar %[1]s e avisar este endereço quando a pontuação de prontidão pós-quântica mudar.\n\nConfirme aqui:\n%[2]s\n\nVerificamos uma vez por semana e só escrevemos quando algo muda. Se não foi você, ignore este e-mail e nada acontecerá; o pedido expira em dois dias.\n\nPQ Ready, %[3]s\n",
		"%s: a pontuação pós-quântica subiu de %d para %d", "%s: a pontuação pós-quântica caiu de %d para %d",
		"%[1]s teve %[2]d/100 (%[3]s) na verificação desta semana; em %[6]s eram %[4]d/100 (%[5]s), ou seja, subiu.",
		"%[1]s teve %[2]d/100 (%[3]s) na verificação desta semana; em %[6]s eram %[4]d/100 (%[5]s), ou seja, caiu.",
		"O que corrigir primeiro:",
		"Relatório completo: %[1]s\n\nParar estes e-mails: %[2]s\n",
		"%s: o Chrome e o Edge vão bloquear o certificado em 15 de março de 2027",
	},
	"es": {
		"Confirme: seguir %s en su preparación poscuántica",
		"Alguien (esperamos que usted) pidió a PQ Ready que siga %[1]s y avise a esta dirección cuando cambie su puntuación de preparación poscuántica.\n\nConfirme aquí:\n%[2]s\n\nVerificamos una vez por semana y solo escribimos cuando algo cambia. Si no fue usted, ignore este correo y no pasará nada; la solicitud caduca en dos días.\n\nPQ Ready, %[3]s\n",
		"%s: la puntuación poscuántica subió de %d a %d", "%s: la puntuación poscuántica bajó de %d a %d",
		"%[1]s obtuvo %[2]d/100 (%[3]s) en la verificación de esta semana; el %[6]s tenía %[4]d/100 (%[5]s), es decir, subió.",
		"%[1]s obtuvo %[2]d/100 (%[3]s) en la verificación de esta semana; el %[6]s tenía %[4]d/100 (%[5]s), es decir, bajó.",
		"Qué corregir primero:",
		"Informe completo: %[1]s\n\nDejar de recibir estos correos: %[2]s\n",
		"%s: Chrome y Edge bloquearán su certificado el 15 de marzo de 2027",
	},
	"tr": {
		"Onaylayın: %s için kuantum sonrası hazırlık takibi",
		"Biri (umarız sizsiniz) PQ Ready'den %[1]s alan adını izlemesini ve kuantum sonrası hazırlık puanı değiştiğinde bu adrese haber vermesini istedi.\n\nBuradan onaylayın:\n%[2]s\n\nHaftada bir kontrol ediyor, yalnızca bir şey değiştiğinde yazıyoruz. Bu isteği siz yapmadıysanız bu e-postayı yok sayın; hiçbir şey olmaz ve istek iki gün içinde geçerliliğini yitirir.\n\nPQ Ready, %[3]s\n",
		"%s: kuantum sonrası puanı yükseldi (%d → %d)", "%s: kuantum sonrası puanı düştü (%d → %d)",
		"%[1]s bu haftaki kontrolde %[2]d/100 (%[3]s) aldı; %[6]s tarihinde %[4]d/100 (%[5]s) idi, yani yükseldi.",
		"%[1]s bu haftaki kontrolde %[2]d/100 (%[3]s) aldı; %[6]s tarihinde %[4]d/100 (%[5]s) idi, yani düştü.",
		"Önce bunları düzeltin:",
		"Raporun tamamı: %[1]s\n\nBu e-postaları durdurun: %[2]s\n",
		"%s: Chrome ve Edge 15 Mart 2027'de sertifikasını engelleyecek",
	},
	"fr": {
		"Confirmez : suivre la préparation post-quantique de %s",
		"Quelqu'un (vous, nous l'espérons) a demandé à PQ Ready de suivre %[1]s et de prévenir cette adresse quand son score de préparation post-quantique change.\n\nConfirmez ici :\n%[2]s\n\nNous vérifions une fois par semaine et n'écrivons que lorsque quelque chose change. Si la demande ne vient pas de vous, ignorez cet e-mail : rien ne se passera et la demande expire dans deux jours.\n\nPQ Ready, %[3]s\n",
		"%s : le score post-quantique est passé de %d à %d, en hausse", "%s : le score post-quantique est passé de %d à %d, en baisse",
		"%[1]s a obtenu %[2]d/100 (%[3]s) lors de la vérification de cette semaine, contre %[4]d/100 (%[5]s) le %[6]s : le score monte.",
		"%[1]s a obtenu %[2]d/100 (%[3]s) lors de la vérification de cette semaine, contre %[4]d/100 (%[5]s) le %[6]s : le score baisse.",
		"À corriger en priorité :",
		"Rapport complet : %[1]s\n\nNe plus recevoir ces e-mails : %[2]s\n",
		"%s : Chrome et Edge bloqueront son certificat le 15 mars 2027",
	},
}

// mailIn returns the email wording and the query suffix that opens our pages
// in the same language.
func mailIn(lang string) (mailText, string) {
	if t, ok := mailTexts[lang]; ok && lang != "en" {
		return t, "&lang=" + lang
	}
	return mailTexts["en"], ""
}

// Mailer sends plain-text email through an SMTP server.
type Mailer struct {
	Host, User, Pass, From string        // Host is host:port
	timeout                time.Duration // for one whole delivery; mailTimeout when 0
}

func (m *Mailer) enabled() bool { return m != nil && m.Host != "" && m.From != "" }

// mailTimeout bounds one delivery from connecting to the last reply.
const mailTimeout = time.Minute

// requireMailTLS refuses to go on in the clear. The messages carry links that
// confirm or stop monitoring, and someone on the path can strip STARTTLS from
// the server's reply. A relay on this machine is the exception.
func requireMailTLS(host string, offered bool) error {
	if ip := net.ParseIP(host); offered || host == "localhost" || ip != nil && ip.IsLoopback() {
		return nil
	}
	return errors.New("mail server doesn't offer STARTTLS; not sending in the clear")
}

// send delivers one message. Port 465 uses TLS from the start; anything
// else must offer STARTTLS, unless it is on this machine.
func (m *Mailer) send(to, subject, body, unsubscribe string) error {
	if strings.ContainsAny(to+subject, "\r\n") {
		return errors.New("bad header")
	}
	host, port, err := net.SplitHostPort(m.Host)
	if err != nil {
		return err
	}
	from, err := mail.ParseAddress(m.From)
	if err != nil {
		return fmt.Errorf("-smtp-from: %w", err)
	}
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
	limit := m.timeout
	if limit == 0 {
		limit = mailTimeout
	}
	deadline := time.Now().Add(limit)
	conn, err := net.DialTimeout("tcp", m.Host, min(limit, 20*time.Second))
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	tlsCfg := &tls.Config{ServerName: host}
	if port == "465" {
		conn = tls.Client(conn, tlsCfg)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if port != "465" {
		offered, _ := c.Extension("STARTTLS")
		if err := requireMailTLS(host, offered); err != nil {
			return err
		}
		if offered {
			if err := c.StartTLS(tlsCfg); err != nil {
				return err
			}
		}
	}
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
	sending chan struct{}
	mu      sync.Mutex
	path    string
	List    []*Watch `json:"watches"`
	mailer  *Mailer
	public  string // https://pq.example.com
}

func openWatches(dir string, m *Mailer, public string) *watchStore {
	s := &watchStore{mailer: m, public: strings.TrimRight(public, "/")}
	if dir == "" {
		return s
	}
	s.path = filepath.Join(dir, "watches.json")
	if b, err := os.ReadFile(s.path); err == nil {
		if err := json.Unmarshal(b, s); err != nil {
			// Saving would replace the subscribers with an empty list: keep
			// the file for someone to repair.
			s.List = nil
			copyTo := fmt.Sprintf("%s.damaged-%d", s.path, time.Now().Unix())
			log.Printf("watch: can't read %s (%v); keeping it as %s", s.path, err, copyTo)
			if err := os.Rename(s.path, copyTo); err != nil {
				log.Printf("watch: %v; monitoring is off", err)
				s.path = ""
			}
		}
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

// canInvite limits the rate of new invitations instead of reserving active
// capacity for 48 hours. The caller holds the store lock. Count recent
// confirmations too, so confirming does not immediately reset the budget.
func (s *watchStore) canInvite(email, domain string, now time.Time) bool {
	total, here := 0, 0
	for _, w := range s.List {
		if w.Email == email && w.Domain == domain {
			return false
		}
		if now.Sub(w.Created) < time.Hour {
			total++
			if w.Email == email {
				here++
			}
		}
	}
	return total < watchInvitesHourly && here < watchInvitesPerEmail
}

// request records an unconfirmed watch and emails the confirmation link.
// The answer is the same whether or not the address is already watching,
// so the form can't be used to find out who watches what.
func (s *watchStore) request(email, domain, lang string) error {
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
	if !s.canInvite(email, domain, now) {
		s.mu.Unlock()
		return nil
	}
	if s.sending == nil {
		s.sending = make(chan struct{}, 16)
	}
	select {
	case s.sending <- struct{}{}:
	default:
		s.mu.Unlock()
		return nil
	}
	w := &Watch{Email: email, Domain: domain, Token: newToken(), Created: now.UTC(), Lang: lang}
	s.List = append(s.List, w)
	if err = s.saveLocked(); err != nil {
		s.List = s.List[:len(s.List)-1]
		<-s.sending
		s.mu.Unlock()
		fmt.Fprintln(os.Stderr, "watch: could not persist invitation")
		return nil
	}
	s.mu.Unlock()
	// Do not disclose membership through SMTP latency or delivery errors.
	go func() {
		defer func() { <-s.sending }()
		txt, q := mailIn(lang)
		link := s.public + "/watch.html?confirm=" + w.Token + q
		if err := s.mailer.send(email, fmt.Sprintf(txt.confirmSubject, domain), fmt.Sprintf(txt.confirmBody, domain, link, s.public), ""); err != nil {
			s.mu.Lock()
			defer s.mu.Unlock()
			if !w.Confirmed {
				s.List = slices.DeleteFunc(s.List, func(v *Watch) bool { return v == w })
				if s.saveLocked() != nil {
					fmt.Fprintln(os.Stderr, "watch: could not remove failed invitation")
				}
			}
			fmt.Fprintln(os.Stderr, "watch: confirmation delivery failed")
		}
	}()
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
		if time.Since(w.Created) >= watchUnconfirm {
			return nil, errors.New("This confirmation link has expired.")
		}
		active, here := 0, 0
		for _, other := range s.List {
			if other.Confirmed {
				active++
				if other.Email == w.Email {
					here++
				}
			}
		}
		if here >= watchPerEmail {
			return nil, fmt.Errorf("One address can watch up to %d domains.", watchPerEmail)
		}
		if active >= watchMax {
			return nil, errors.New("Monitoring is full right now. Please try again later.")
		}
		before := *w
		w.Confirmed = true
		if baseline != nil && baseline.Domain == w.Domain && baseline.Overall != StError {
			w.LastScore, w.LastGrade, w.LastCheck = baseline.Score.Value, baseline.Score.Grade, baseline.CheckedAt
		}
		if err := s.saveLocked(); err != nil {
			*w = before
			return nil, errors.New("Could not save confirmation. Please try again.")
		}
	}
	cp := *w
	return &cp, nil
}

var errStopSave = errors.New("Could not save unsubscribe. Please try again.")

func (s *watchStore) stop(token string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, w := range s.List {
		if w.Token == token && len(token) == 36 {
			before := s.List
			// Use a separate backing array so a failed save cannot overwrite
			// the old list while removing a middle element.
			next := make([]*Watch, 0, len(before)-1)
			next = append(next, before[:i]...)
			s.List = append(next, before[i+1:]...)
			if err := s.saveLocked(); err != nil {
				s.List = before
				return "", errStopSave
			}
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
// write about. A first result (no score yet) is recorded silently. A site
// newly found to be heading for the Chrome and Edge P-256 cut-off gets one
// email about that even when its score hasn't moved.
func changeMail(w *Watch, r *Report, public string) (subject, body string) {
	if w.LastCheck.IsZero() || w.LastGrade == "" || r.Overall == StError {
		return "", ""
	}
	d := r.Score.Value - w.LastScore
	moved := r.Score.Grade != w.LastGrade || d >= watchMinChange || -d >= watchMinChange
	txt, q := mailIn(w.Lang)
	r = localize(r, w.Lang)
	warn := p256Warning(r)
	if w.P256Warned {
		warn = ""
	}
	if !moved && warn == "" {
		return "", ""
	}
	subjectFmt, lineFmt, date := txt.rose, txt.up, w.LastCheck.Format("2006-01-02")
	if d < 0 {
		subjectFmt, lineFmt = txt.dropped, txt.down
	}
	if w.Lang == "" || w.Lang == "en" {
		date = w.LastCheck.Format("2 Jan 2006")
	}
	var b strings.Builder
	if warn != "" {
		subject = fmt.Sprintf(txt.p256Subject, w.Domain)
		b.WriteString(warn + "\n")
	}
	if moved {
		if warn != "" {
			b.WriteString("\n")
		} else {
			subject = fmt.Sprintf(subjectFmt, w.Domain, w.LastScore, r.Score.Value)
		}
		fmt.Fprintf(&b, lineFmt+"\n\n", w.Domain, r.Score.Value, r.Score.Grade, w.LastScore, w.LastGrade, date)
		b.WriteString(r.Summary.Headline + "\n")
	}
	if len(r.Actions) > 0 {
		b.WriteString("\n" + txt.fixFirst + "\n")
		for i, a := range r.Actions {
			if i == 3 {
				break
			}
			if a.Title == "" {
				a.Title = strings.SplitN(a.Text, ". ", 2)[0]
			}
			fmt.Fprintf(&b, "- %s\n", a.Title)
		}
	}
	b.WriteString("\n" + fmt.Sprintf(txt.footer, public+"/?d="+w.Domain+q, public+"/watch.html?stop="+w.Token+q))
	return subject, b.String()
}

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
					w.P256Warned = w.P256Warned || p256Warning(r) != ""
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
	WebPQ  int    `json:"web_pq"`           // percent of sites whose website uses ML-KEM
	Region string `json:"region,omitempty"` // for a country: the region it is in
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
	Region     string       `json:"region,omitempty"` // a region or country code; empty for the whole list
	RegionName string       `json:"region_name,omitempty"`
	Regions    []SectorStat `json:"regions"`   // parts of the world with enough sites
	Countries  []SectorStat `json:"countries"` // countries with enough sites
	Source     string       `json:"source"`
	Generated  string       `json:"generated"`
}

const sectorMinSites = 8 // fewer than this and the comparison means little

// benchmark places score among the leaderboard sites: optionally only
// those in a region or country (by code), and within that a sector. A
// country with fewer than sectorMinSites sites falls back to its region, and
// any other filter that small is dropped.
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
	byCountry, byRegion := map[string][]LeaderEntry{}, map[string][]LeaderEntry{}
	for _, e := range lb.Entries {
		if c, ok := countries[e.Country]; ok {
			byCountry[e.Country] = append(byCountry[e.Country], e)
			byRegion[c.Region] = append(byRegion[c.Region], e)
		}
	}
	for _, r := range regionNames {
		if es := byRegion[r.ID]; len(es) >= sectorMinSites {
			m, _, w := stat(es)
			b.Regions = append(b.Regions, SectorStat{r.ID, r.Name, len(es), m, w, ""})
		}
	}
	for _, c := range slices.Sorted(maps.Keys(byCountry)) {
		if es := byCountry[c]; len(es) >= sectorMinSites {
			m, _, w := stat(es)
			b.Countries = append(b.Countries, SectorStat{c, countries[c].Name, len(es), m, w, countries[c].Region})
		}
	}
	pool := lb.Entries
	region = strings.ToUpper(region)
	if c, ok := countries[region]; ok && len(byCountry[region]) < sectorMinSites {
		region = c.Region
	}
	if es := byCountry[region]; len(es) >= sectorMinSites {
		pool, b.Region, b.RegionName = es, region, countries[region].Name
	} else if es := byRegion[region]; len(es) >= sectorMinSites {
		pool, b.Region, b.RegionName = es, region, regionName(region)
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
			b.Sectors = append(b.Sectors, SectorStat{sn.ID, sn.Name, len(es), m, w, ""})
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
