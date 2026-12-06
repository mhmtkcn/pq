// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

// Industry sectors, for benchmarking a business against its peers. The
// sector is a best guess from the site's own homepage title and
// description, its top-level domain and a short list of well-known sites.
// Visitors can always pick a different sector on the results page.

import (
	"bufio"
	"context"
	"crypto/tls"
	_ "embed"
	"html"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Sectors, in the order the website lists them.
var sectorNames = []struct{ ID, Name string }{
	{"finance", "Finance and banking"},
	{"insurance", "Insurance"},
	{"healthcare", "Healthcare"},
	{"government", "Government"},
	{"education", "Education and research"},
	{"retail", "Retail and e-commerce"},
	{"media", "Media and publishing"},
	{"technology", "Technology and software"},
	{"telecom", "Telecom and internet"},
	{"travel", "Travel and hospitality"},
	{"crypto", "Crypto and digital assets"},
	{"other", "Other"},
}

func sectorName(id string) string {
	for _, s := range sectorNames {
		if s.ID == id {
			return s.Name
		}
	}
	return ""
}

//go:embed sectors.txt
var sectorSeed string

//go:embed countries.txt
var countrySeed string

// countrySites lists the organisations in countries.txt; knownCountry maps
// each to its country.
var (
	countrySites []string
	knownCountry = map[string]string{}
)

// regionNames are the parts of the world a result can be compared within.
var regionNames = []struct{ ID, Name string }{
	{"NA", "North America"}, {"LATAM", "Latin America"}, {"EU", "Europe"}, {"APAC", "Asia-Pacific"}, {"MEA", "Middle East and Africa"},
}

func regionName(id string) string {
	for _, r := range regionNames {
		if r.ID == id {
			return r.Name
		}
	}
	return ""
}

// countries the website can compare within, by ISO code, with their region.
var countries = map[string]struct{ Name, Region string }{
	"US": {"United States", "NA"}, "CA": {"Canada", "NA"},
	"BR": {"Brazil", "LATAM"}, "MX": {"Mexico", "LATAM"}, "AR": {"Argentina", "LATAM"}, "CL": {"Chile", "LATAM"}, "CO": {"Colombia", "LATAM"}, "PE": {"Peru", "LATAM"}, "UY": {"Uruguay", "LATAM"}, "EC": {"Ecuador", "LATAM"}, "BO": {"Bolivia", "LATAM"}, "PY": {"Paraguay", "LATAM"}, "VE": {"Venezuela", "LATAM"}, "CR": {"Costa Rica", "LATAM"}, "PA": {"Panama", "LATAM"}, "GT": {"Guatemala", "LATAM"}, "DO": {"Dominican Republic", "LATAM"}, "SV": {"El Salvador", "LATAM"}, "HN": {"Honduras", "LATAM"}, "NI": {"Nicaragua", "LATAM"}, "CU": {"Cuba", "LATAM"}, "PR": {"Puerto Rico", "LATAM"},
	"GB": {"United Kingdom", "EU"}, "DE": {"Germany", "EU"}, "FR": {"France", "EU"}, "IT": {"Italy", "EU"}, "ES": {"Spain", "EU"}, "PT": {"Portugal", "EU"}, "NL": {"Netherlands", "EU"}, "BE": {"Belgium", "EU"}, "SE": {"Sweden", "EU"}, "NO": {"Norway", "EU"}, "DK": {"Denmark", "EU"}, "FI": {"Finland", "EU"}, "CH": {"Switzerland", "EU"}, "AT": {"Austria", "EU"}, "IE": {"Ireland", "EU"}, "PL": {"Poland", "EU"}, "CZ": {"Czechia", "EU"}, "GR": {"Greece", "EU"}, "RO": {"Romania", "EU"}, "HU": {"Hungary", "EU"}, "UA": {"Ukraine", "EU"}, "RU": {"Russia", "EU"}, "TR": {"Türkiye", "EU"},
	"IN": {"India", "APAC"}, "JP": {"Japan", "APAC"}, "KR": {"South Korea", "APAC"}, "CN": {"China", "APAC"}, "TW": {"Taiwan", "APAC"}, "HK": {"Hong Kong", "APAC"}, "SG": {"Singapore", "APAC"}, "ID": {"Indonesia", "APAC"}, "MY": {"Malaysia", "APAC"}, "TH": {"Thailand", "APAC"}, "VN": {"Vietnam", "APAC"}, "PH": {"Philippines", "APAC"}, "AU": {"Australia", "APAC"}, "NZ": {"New Zealand", "APAC"}, "PK": {"Pakistan", "APAC"}, "BD": {"Bangladesh", "APAC"},
	"AE": {"United Arab Emirates", "MEA"}, "SA": {"Saudi Arabia", "MEA"}, "IL": {"Israel", "MEA"}, "EG": {"Egypt", "MEA"}, "ZA": {"South Africa", "MEA"}, "NG": {"Nigeria", "MEA"}, "KE": {"Kenya", "MEA"}, "MA": {"Morocco", "MEA"}, "QA": {"Qatar", "MEA"},
}

// countryOf guesses a domain's country from the seed list or its top-level
// domain: a country code (.de, .co.uk, .com.br) or .gov, .edu and .mil,
// which belong to the United States.
func countryOf(domain string) string {
	d := strings.ToLower(domain)
	if c, ok := knownCountry[d]; ok {
		return c
	}
	cc := strings.ToUpper(d[strings.LastIndex(d, ".")+1:])
	switch cc {
	case "UK":
		cc = "GB"
	case "GOV", "EDU", "MIL":
		cc = "US"
	}
	if _, ok := countries[cc]; ok {
		return cc
	}
	return ""
}

// industrySites lists the organisations in sectors.txt, in file order.
var industrySites []string

func init() {
	cs := bufio.NewScanner(strings.NewReader(countrySeed))
	for cs.Scan() {
		f := strings.Fields(cs.Text())
		if len(f) != 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		knownCountry[f[1]] = f[0]
		countrySites = append(countrySites, f[1])
	}
	sc := bufio.NewScanner(strings.NewReader(sectorSeed))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		knownSectors[f[1]] = f[0]
		industrySites = append(industrySites, f[1])
	}
}

// knownSectors covers popular sites whose homepage text doesn't say much.
var knownSectors = map[string]string{
	"paypal.com": "finance", "bankofamerica.com": "finance", "chase.com": "finance", "wellsfargo.com": "finance", "binance.com": "finance",
	"tradingview.com": "finance", "visa.com": "finance", "mastercard.com": "finance", "stripe.com": "finance", "americanexpress.com": "finance",
	"capitalone.com": "finance", "citi.com": "finance", "fidelity.com": "finance", "schwab.com": "finance", "coinbase.com": "finance", "hsbc.com": "finance",
	"amazon.com": "retail", "ebay.com": "retail", "ebay.de": "retail", "ebay.co.uk": "retail", "walmart.com": "retail", "target.com": "retail",
	"costco.com": "retail", "lowes.com": "retail", "ikea.com": "retail", "nike.com": "retail", "shopify.com": "retail", "etsy.com": "retail",
	"aliexpress.com": "retail", "temu.com": "retail", "homedepot.com": "retail", "bestbuy.com": "retail", "kleinanzeigen.de": "retail", "mobile.de": "retail",
	"booking.com": "travel", "airbnb.com": "travel", "tripadvisor.com": "travel", "marriott.com": "travel", "expedia.com": "travel", "uber.com": "travel",
	"flightradar24.com": "travel", "hilton.com": "travel", "united.com": "travel", "delta.com": "travel",
	"nytimes.com": "media", "theguardian.com": "media", "washingtonpost.com": "media", "wsj.com": "media", "ft.com": "media", "cnn.com": "media",
	"foxnews.com": "media", "bbc.com": "media", "bbc.co.uk": "media", "cbsnews.com": "media", "apnews.com": "media", "reuters.com": "media", "time.com": "media",
	"latimes.com": "media", "huffpost.com": "media", "telegraph.co.uk": "media", "lemonde.fr": "media", "bild.de": "media", "indiatimes.com": "media",
	"people.com": "media", "theverge.com": "media", "cnet.com": "media", "medium.com": "media", "substack.com": "media", "youtube.com": "media",
	"netflix.com": "media", "spotify.com": "media", "twitch.tv": "media", "max.com": "media", "primevideo.com": "media", "paramountplus.com": "media",
	"weather.com": "media", "accuweather.com": "media", "pbs.org": "media", "fandom.com": "media", "soundcloud.com": "media", "vimeo.com": "media",
	"t-mobile.com": "telecom", "verizon.com": "telecom", "att.com": "telecom", "vodafone.com": "telecom", "t-online.de": "telecom", "free.fr": "telecom",
	"speedtest.net": "telecom", "cloudflare.com": "telecom", "akamai.com": "telecom", "namecheap.com": "telecom", "godaddy.com": "telecom",
	"bluehost.com": "telecom", "hostgator.com": "telecom", "digitalocean.com": "telecom", "linode.com": "telecom", "comcast.com": "telecom",
	"who.int": "healthcare", "cdc.gov": "government", "nih.gov": "government", "fda.gov": "government", "mayoclinic.org": "healthcare",
	"webmd.com": "healthcare", "clevelandclinic.org": "healthcare", "ancestry.com": "other",
	"gov.uk": "government", "service.gov.uk": "government", "bund.de": "government", "ca.gov": "government", "nasa.gov": "government", "nist.gov": "government", "loc.gov": "government",
	"harvard.edu": "education", "berkeley.edu": "education", "arxiv.org": "education", "researchgate.net": "education", "academia.edu": "education",
	"mdpi.com": "education", "wiley.com": "education", "tandfonline.com": "education", "sagepub.com": "education", "doi.org": "education",
	"instructure.com": "education", "openai.com": "technology", "anthropic.com": "technology", "meta.com": "technology", "dropbox.com": "technology",
	"cnbc.com": "media", "jotform.com": "technology", "zillow.com": "other", "scorecardresearch.com": "technology", "weebly.com": "technology",
	"statista.com": "media", "wordpress.com": "technology", "unpkg.com": "technology", "expireddomains.com": "other", "afternic.com": "other", "clever.com": "education", "classlink.com": "education", "ted.com": "education",
	"geico.com": "insurance", "progressive.com": "insurance", "statefarm.com": "insurance", "allstate.com": "insurance", "allianz.com": "insurance", "axa.com": "insurance",
}

// reGov matches government names: .gov and .mil, and national forms such as
// gov.uk, x.gov.br, x.gob.mx, x.gouv.fr, x.go.jp, x.gc.ca, x.govt.nz and x.bund.de.
var reGov = regexp.MustCompile(`(^|\.)(gov|gob|gouv|govt|go|gc|mil|bund)(\.[a-z]{2})?$`)

type kw struct {
	sector string
	words  []string
}

// Keywords in a homepage title or description, roughly most specific first.
var sectorKeywords = []kw{
	{"insurance", []string{"insurance", "insurer", "underwriting", "policyholder", "car insurance", "life insurance"}},
	{"finance", []string{"bank", "banking", "credit card", "mortgage", "loan", "brokerage", "trading", "crypto", "bitcoin", "payments", "wealth", "savings account", "financial"}},
	{"healthcare", []string{"health", "hospital", "clinic", "medical", "patient", "pharmacy", "doctor", "medicine", "care provider"}},
	{"government", []string{"government", "official website of", "ministry", "federal", "city of", "county of", "department of", "agency"}},
	{"education", []string{"university", "college", "school", "academy", "journal", "learning", "students", "courses"}},
	{"travel", []string{"hotel", "flights", "travel", "vacation", "airline", "booking", "resort", "rides", "car rental"}},
	{"retail", []string{"shop", "store", "buy", "deals", "shopping", "free shipping", "marketplace", "fashion", "clothing", "furniture", "groceries"}},
	{"media", []string{"news", "breaking", "magazine", "newspaper", "stories", "video", "music", "podcast", "streaming", "watch", "tv", "weather", "entertainment"}},
	{"telecom", []string{"mobile plans", "broadband", "internet service", "wireless", "telecom", "hosting", "domain names", "dns", "cdn", "isp"}},
	{"technology", []string{"software", "platform", "developer", "api", "cloud", "saas", "ai", "app", "analytics", "security", "data", "open source", "code"}},
}

// classifySector guesses a sector from the domain and homepage text.
func classifySector(domain, title, desc string) string {
	d := strings.ToLower(domain)
	if s, ok := knownSectors[d]; ok {
		return s
	}
	switch {
	case reGov.MatchString(d):
		return "government"
	case strings.HasSuffix(d, ".edu") || strings.Contains(d, ".edu.") || strings.Contains(d, ".ac."):
		return "education"
	case strings.HasSuffix(d, ".bank"):
		return "finance"
	case strings.HasSuffix(d, ".insurance"):
		return "insurance"
	}
	text := reNonWord.ReplaceAllString(" "+strings.ToLower(title+" "+desc)+" ", " ")
	best, bestN := "", 0
	for _, k := range sectorKeywords {
		n := 0
		for _, w := range k.words {
			if strings.Contains(text, " "+w+" ") || strings.Contains(text, " "+w+"s ") {
				n++
			}
		}
		if n > bestN {
			best, bestN = k.sector, n
		}
	}
	if best != "" {
		return best
	}
	return "other"
}

var (
	reNonWord = regexp.MustCompile(`[^a-z0-9]+`)
	reTitle   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reMeta    = regexp.MustCompile(`(?is)<meta\s[^>]*>`)
	reAttr    = regexp.MustCompile(`(?is)(name|property|content)\s*=\s*("([^"]*)"|'([^']*)')`)
)

// homepageText reads a homepage's title and description (or og:description).
func homepageText(body string) (title, desc string) {
	if m := reTitle.FindStringSubmatch(body); m != nil {
		title = strings.TrimSpace(html.UnescapeString(m[1]))
	}
	for _, tag := range reMeta.FindAllString(body, 40) {
		var name, content string
		for _, a := range reAttr.FindAllStringSubmatch(tag, -1) {
			v := a[3] + a[4]
			switch strings.ToLower(a[1]) {
			case "name", "property":
				name = strings.ToLower(v)
			case "content":
				content = v
			}
		}
		if (name == "description" || name == "og:description") && desc == "" {
			desc = strings.TrimSpace(html.UnescapeString(content))
		}
	}
	if len(title) > 200 {
		title = title[:200]
	}
	if len(desc) > 400 {
		desc = desc[:400]
	}
	return
}

// sectorOf fetches the homepage (through the checker's guarded dialer)
// and guesses the sector.
func (c *Checker) sectorOf(ctx context.Context, domain string) string {
	if s, ok := knownSectors[domain]; ok {
		return s
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	tr := &http.Transport{DialContext: c.dialer.DialContext, TLSClientConfig: &tls.Config{}, DisableKeepAlives: true}
	cl := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	var title, desc string
	for _, host := range []string{domain, "www." + domain} {
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; pq; +https://github.com/mhmtkcn/pq)")
		req.Header.Set("Accept-Language", "en")
		resp, err := cl.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		resp.Body.Close()
		title, desc = homepageText(string(b))
		if title != "" || desc != "" {
			break
		}
	}
	return classifySector(domain, title, desc)
}
