# PQ Ready

Type in a domain and find out whether its website, email and DNS are ready for
post-quantum cryptography. Works as a website or as a command-line script.
One Go binary. The only external Go package is golang.org/x/net/publicsuffix for registered-domain limits.

**Try it:** https://pq.akcin.net

> **Before production use.** Use this software at your own risk. We
> recommend testing each release in a staging environment that mirrors
> production. In particular, compare scan results with the actual
> configuration of the services you operate.

## Post-quantum status

**Ready.** PQ Ready's own website and API are served over TLS 1.3 with the
hybrid X25519 + ML-KEM-768 key exchange, and it checks itself with the same
test it runs on everyone else. When pq serves HTTPS itself it also accepts
SecP384r1MLKEM1024 (the CNSA 2.0 hybrid) and SecP256r1MLKEM768.

Not post-quantum yet: the TLS certificate signature (ECDSA or RSA, until public
certificate authorities issue post-quantum certificates).

## What it checks

| Check | How | Counts toward verdict |
|---|---|---|
| Website | TLS to `domain:443` and `www.domain:443` like a browser (post-quantum and classical offered together), plus one handshake offering **only** `X25519MLKEM768`. Supported but not chosen = partly ready. A server that refuses it but accepts `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` is also partly ready, since browsers don't offer those | Yes |
| Website extras | ML-KEM-1024 for CNSA 2.0 (pure and P-384 hybrid), TLS 1.0/1.1, HSTS, server software and CDN | Shown, with fixes |
| Sampled addresses | Each A/AAAA address (IPv4 and IPv6, up to 8) is offered only `X25519MLKEM768`. A test cannot identify all backends behind a load balancer | Yes (downgrades Ready to Partly ready) |
| RSA key exchange | TLS 1.2 `TLS_RSA_WITH_*` suites have no forward secrecy: whoever later breaks the certificate's RSA key decrypts every recorded session | Warning, with fix |
| Key reuse between connections | Four TLS 1.3 (X25519) and four TLS 1.2 (ECDHE) handshakes to one address; any repeated server key means it is cached, so one recovered key decrypts every session that used it. A repeat is proof; no repeat is not, since some servers rotate the cached key | Warning, with fix |
| HTTP/3 (QUIC) | A real QUIC v1 handshake to the port in `Alt-Svc`, built in-house (RFC 9001 Initial packets, Go's TLS for the ClientHello), reading which group the server picks. CDNs often run a different TLS stack for QUIC | Yes (classical over QUIC downgrades Ready to Partly ready) |
| Certificate chain | One local verification path or, on failure, the certificates sent by the server: key types, weak links (RSA under 2048 bits, SHA-1), ML-DSA/SLH-DSA/composite signatures, and lifetime against the CA/Browser Forum limits (100 days from March 2027, 47 days from March 2029) | Shown, with fixes |
| Third parties | Outside hosts the homepage HTML loads (scripts first, then frames, styles, images), up to 8, same post-quantum test | No (other companies run them) |
| Subdomains | Names from Certificate Transparency logs (crt.sh, Cert Spotter fallback); the first 40 names are resolved in parallel and up to 10 live ones tested, login/API/VPN/mail first. Names that no longer resolve or don't answer on 443 are shown as "Not reachable — skipped" and left out of the score | Yes (on by default) |
| Email | STARTTLS on port 25 for up to 3 MX hosts, same tests | Yes |
| Email downgrade protection | MTA-STS policy mode, TLS-RPT, and DNSSEC-validated DANE TLSA; when the mail servers publish no TLSA records (as with most hosted providers) the advice is MTA-STS, starting in testing mode | Shown as a flag on the email card, not as a server |
| DNS | DNSSEC at the enclosing zone: algorithms, chain of trust, smallest RSA key, SHA-1 algorithms, NSEC3 iterations | No (no PQ DNSSEC algorithm exists yet) |
| Crypto agility | CAA records (which CAs may issue), HTTPS/SVCB records (RFC 9460) and an Encrypted Client Hello key in them | No |
| SSH *(opt-in)* | Key exchanges offered on port 22 (`mlkem768x25519-sha256`, `sntrup761x25519`) | Yes |
| Email clients *(opt-in)* | IMAPS, POP3S, submission (465/587) from SRV records, your mail provider, or `imap.`/`smtp.`/`mail.` | Yes |
| Name servers *(opt-in)* | DNS over TLS on port 853 (RFC 9539) | No |
| Other TLS services *(opt-in)* | Alternate HTTPS (8443, 4443), LDAPS (636), FTPS (990), RDP (3389, after the X.224 negotiation), SIP-TLS (5061), XMPP (5223), MQTT (8883). Only open ports are tested | Yes |
| Time server *(named host)* | NTS key establishment on port 4460 | Yes |
| DNS resolver *(named host)* | DNS over TLS (853) and DNS over HTTPS (`/dns-query`) | Yes |

## Readiness score (0 to 100)

Every report has a score and a letter grade, in the JSON (`score.value`,
`score.grade`, `score.breakdown`), the CLI output, the CSV and the badge.

| Part | Points | Earns full points when |
|---|---|---|
| Website key exchange | 35 | The domain and www use X25519MLKEM768 (partly ready earns half) |
| Subdomains | 15 | Every tested subdomain does |
| Email key exchange | 15 | Every MX host does |
| TLS configuration | 15 | TLS 1.3 (5), TLS 1.0/1.1 off (4), no RSA key exchange (4), HSTS (2) |
| Email downgrade protection | 5 | MTA-STS in enforce mode or DANE |
| DNSSEC | 5 | Signed and validating (3 if it has weaknesses to fix) |
| Third parties | 5 | Every outside host the homepage loads uses ML-KEM |
| Crypto agility | 5 | CAA, an HTTPS record, and ECH |
| Each optional probe | 5 | SSH, mail clients, other TLS services, NTS, resolver, when you run them |

The verdict (Ready / Partly ready / Not ready) looks only at key exchange on
your own servers. Third parties, DNSSEC and crypto agility count toward the
score but can't change the verdict; the results page labels them that way.

## Standards and scoring scope

PQ Ready reports observed protocol behavior. The following IETF references
provide the standardization context for the findings; they do not define
PQ Ready's numerical readiness score.

| Area | IETF references | Scope |
|---|---|---|
| TLS and hybrid key exchange | [RFC 8446](https://www.rfc-editor.org/info/rfc8446), [RFC 10024](https://www.rfc-editor.org/info/rfc10024), [RFC 8996](https://www.rfc-editor.org/info/rfc8996) | TLS 1.3, hybrid ECDHE/ML-KEM key agreement, and deprecation of TLS 1.0/1.1 |
| QUIC and HTTP/3 | [RFC 9001](https://www.rfc-editor.org/info/rfc9001), [RFC 9114](https://www.rfc-editor.org/info/rfc9114) | TLS over QUIC and HTTP/3 context |
| Email policy | [RFC 8461](https://www.rfc-editor.org/info/rfc8461), [RFC 7672](https://www.rfc-editor.org/info/rfc7672) | MTA-STS and SMTP DANE |
| DNSSEC | [RFC 4033](https://www.rfc-editor.org/info/rfc4033), [RFC 4034](https://www.rfc-editor.org/info/rfc4034), [RFC 4035](https://www.rfc-editor.org/info/rfc4035), [RFC 9364](https://www.rfc-editor.org/info/rfc9364) | DNSSEC status and current operational guidance |
| DNS service metadata and ECH | [RFC 8659](https://www.rfc-editor.org/info/rfc8659), [RFC 9460](https://www.rfc-editor.org/info/rfc9460), [RFC 9849](https://www.rfc-editor.org/info/rfc9849) | CAA, SVCB/HTTPS records and Encrypted Client Hello |
| Encrypted DNS and NTS | [RFC 7858](https://www.rfc-editor.org/info/rfc7858), [RFC 8484](https://www.rfc-editor.org/info/rfc8484), [RFC 8915](https://www.rfc-editor.org/info/rfc8915) | Optional measurements of encrypted DNS and Network Time Security |

Observed support at a single point in time is not proof of exhaustive
protocol conformance, certificate-signature readiness, or regulatory
compliance. The score is a project-defined summary of the available
evidence. Unavailable website results do not contribute to TLS
configuration scoring; missing evidence of a protection does not earn
points for that protection.

## What to fix first, deadlines and CBOM

Every report has a ranked list of fixes. Each one says what it's worth
("+5 points", worked out by re-scoring the report with that fix done), the
same fix on several hosts is listed once, and the top of the list shows the
projected score once they're all done. Fixes come with copy-paste snippets
for nginx, Caddy, HAProxy, Apache and Go (Postfix and Exim for mail; DNS
records and the policy file for MTA-STS). Advice with nothing to do goes
under "Worth knowing".

The deadlines view lines each finding up against published dates: [NIST revised transition schedule](https://csrc.nist.gov/projects/crypto-transitions/timelines) (30 December 2026: smaller elliptic curves deprecated now, new standalone use disallowed from 2028; other covered algorithms deprecated from 2029 and generally planned to be disallowed from 2033), the EU's coordinated PQC roadmap, NSA CNSA 2.0, the CA/Browser Forum
certificate lifetime limits, and RFC 8996 for TLS 1.0/1.1.

`-format cbom` (and the CBOM button on a result) exports a Cryptography Bill
of Materials in CycloneDX 1.6: every algorithm, protocol and certificate
found, with NIST quantum security levels.

### Interpreting a score

Missing services are excluded. For each applicable web name the checker counts
five observations (key exchange, TLS version, legacy TLS, RSA key exchange and
HSTS). An unreachable web name leaves five unknown. Only a server refusal
earns refusal points. An unreadable response leaves HSTS unverified.
An active HSTS policy needs a positive max-age ([RFC 6797](https://www.rfc-editor.org/rfc/rfc6797)).

The JSON fields `score.web_checks` and `score.web_unknown` describe this web
sample. If web evidence is missing or no connection could be tested,
`score.incomplete` is true and `score.grade` is `Incomplete`. The numeric
value is a provisional calculation for API compatibility. Exclude these
results from comparisons. They do not update scores in history, public
badges, rankings or weekly change alerts. A badge may retain an earlier
verified result until expiry.

For complete reports the available weights are scaled to 100. Grades are
A+ from 95, A from 85, B from 70, C from 50, D from 30 and F below 30.

### Evidence and scope

- [RFC 8461 §§3–4](https://www.rfc-editor.org/rfc/rfc8461#section-3) defines
  MTA-STS. The checker requires a verified HTTPS 200 response without
  redirects, validates the core policy fields and compares MX patterns
  with all listed MX names. A wildcard matches one label.
- [RFC 7672 §2](https://www.rfc-editor.org/rfc/rfc7672#section-2) describes
  SMTP DANE. The publication check samples up to three MX hosts. It
  requires resolver-validated TLSA evidence across the full MX set for
  full publication credit. More than three hosts cannot earn full credit
  from this sample alone. The check does not authenticate the MX RRset
  or match TLSA data to the SMTP certificate. An enforcing MTA-STS
  policy can independently qualify for policy credit.
- The [NIST transition schedule](https://csrc.nist.gov/projects/crypto-transitions/timelines) supersedes IR 8547 dates. See the [US joint statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) for immediate mitigation priorities. Observed deprecated standalone TLS groups, certificate keys and DNSSEC algorithms trigger separate timeline findings; this is not an exhaustive inventory or a VPN/IKE/pairing-cryptography probe. Approved composite key establishment using ML-KEM is not flagged merely for containing a classical component. Scores are unchanged for historical comparability. Check federal and sector-specific
  requirements separately. Framework rows provide context for a sample
  of public services. They cannot establish organizational compliance.
- The [CNSA 2.0 TLS profile draft](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-07)
  distinguishes algorithm selection from support. Observing a pure or
  hybrid ML-KEM-1024 group alone establishes neither preference nor
  profile conformance.
- [Chrome's announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
  concerns publicly trusted CA paths. The checker inspects the paths
  returned by Go using local trust roots. Browser path selection may differ.
- Microsoft documents [KB5099536](https://support.microsoft.com/en-au/servicing/os/windows-server/2026/07/july-14-2026-kb5099536-os-build-26100-33158)
  and [Schannel group configuration](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/browsers-and-post-quantum-cryptography/4579454).
  Confirm the application actually uses Schannel.
- [Postfix 3.10 release notes](https://www.postfix.org/announcements/postfix-3.10.0.html)
  describe delegating group selection to [OpenSSL 3.5](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/).
  Inspect the linked library and distribution defaults before making changes.

ML-KEM-1024 is tested with a hand-built TLS 1.3 ClientHello that offers one
group and no key share: a server that supports it must answer with a
HelloRetryRequest naming it. That covers groups Go's TLS client doesn't
implement, without completing a handshake.

Every problem comes with a fix for the software it detects: nginx, Apache,
IIS, Caddy, Postfix, Exim, Exchange or OpenSSH, or "ask your CDN or mail
provider" when someone else runs the TLS. Risks that don't change the key
exchange verdict, such as strippable STARTTLS, are listed as warnings.

The probes beyond web, email and DNS are opt-in because they touch more
ports. Nothing logs in or sends mail.

## Business view

Every report also carries a plain-language layer, shown on the website as **Executive summary** (the default) with a switch to **Engineering detail**:

- **Risk level** (low, moderate, high, critical), a one-line headline, and what's exposed in business terms.
- **Owner and effort** on every fix (web team, email or DNS administrator, or the named supplier), and **Copy as ticket** for Jira or GitHub markdown.
- **Suppliers**: the CDN, email provider, DNS host and third parties the domain depends on, with their readiness.
- **Regulations and frameworks**: findings related to the revised NIST transition schedule, the EU PQC roadmap, PCI DSS 4.0, DORA, NIS2 and CNSA 2.0. Guidance only, not legal advice.
- **Benchmark** against the weekly leaderboard by industry, region and country: `GET /api/benchmark?score=N&sector=finance&region=BR`. `region` is a region (`NA`, `LATAM`, `EU`, `APAC`, `MEA`) or a country code; a country with fewer than 8 sites falls back to its region, and any other filter that small is dropped. Countries come from the domain (`.de`, `.co.uk`, `.gov`…) or from `countries.txt`, a list of well-known organisations per country that the weekly scan adds to the popular sites. The leaderboard page has the same breakdown by region and country. The scan also covers organisations picked by hand (`sectors.txt`): the world's largest banks, crypto services, national governments, insurers and hospitals. Each entry carries a best-guess `sector` and `country`, each business is listed once (`google.de`, `cloudflare.net` and `cloudflare-dns.com` fold into their `.com`), and the leaderboard table opens on the world's 30 most visited sites and apps (a hand-picked list, shown whatever they score) plus every bank, crypto service and government.
- **Data-lifetime calculator** (Mosca's rule) and a printable **one-page report** at `/report.html?domain=…`.
- A P-256 CA on a locally verified path prompts a review against the browser trust store.
- `/about.html` explains the method, score and terms; jargon on the results page has hover definitions.

In JSON these are `summary`, `suppliers`, `compliance`, and `title`/`owner`/`effort` on each action.

### Languages

The site is in English, Portuguese (Brazil), Spanish, Turkish and French. English is the default; the language menu in the header (or `?lang=pt|es|tr|fr`) switches, and the choice is remembered. Each language is one file in `web/lang/`, loaded only when chosen (`web/i18n.js`). Translations are written to read naturally, not word for word. `GET /api/check?…&lang=pt` returns the business layer translated: headline, summary, risk, action titles, owners and effort, deadlines, regulations, supplier roles and section titles (`i18n.go`). Findings and config fixes in the engineering detail stay in English. The weekly monitoring emails are sent in the language the visitor was using, and `GET /api/leaderboard?lang=tr` translates each site's top fix.

### Permanent links

"Share this assessment" keeps the result under a permanent link (`/?r=<id>`), so whoever opens it sees that result with its date instead of a new check. `POST /api/snapshot?domain=…` saves the current result (it never starts a check) and `GET /api/snapshot/<id>` returns it; the one-page report takes `?r=<id>` too. Snapshots are gzipped JSON files in `<data>/snapshots/`. A result with gaps (`"partial": true`, when a check timed out) is never reused for another visitor, but stays available for 30 minutes to share, print or export: add `at=<checked_at>` to `/api/check`, `/api/cbom` or `/api/snapshot`.

### Weekly email monitoring

Visitors can ask to be emailed when a domain's score changes. It's off unless the server can send mail:

```
PQ_SMTP_PASSWORD=… pq serve -data /var/lib/pq -public-url https://pq.example.com \
  -smtp-host smtp.example.com:587 -smtp-user alerts@example.com -smtp-from "PQ Ready <alerts@example.com>"
```

Port 465 uses TLS from the start; other ports must offer STARTTLS, except for a relay on the same machine. Requests need the proof of work, are double opt-in (unconfirmed ones expire after two days), allow five confirmed domains per address with a separate invitation budget (5 per recipient and 60 total per rolling hour), and are stored in `<data>/watches.json`. Each watched domain is re-checked weekly; an email goes out when the score moves 3 points or more or the grade changes. Confirm and stop links open `/watch.html`, which acts only on a button click so mail scanners can't trigger them.

## Run it as a script

```sh
go build -o pq .
./pq check example.com
./pq check -format markdown example.com example.org
./pq check -format json example.com > report.json
./pq check -format csv -extended example.com example.org > report.csv
./pq check -nts time.example.com -resolver dns.example.com example.com
./pq check -format cbom example.com > example.cbom.json
./pq check -state scores.json -alert-drop 5 -webhook "$SLACK_URL" example.com
./pq version
```

Flags: `-subdomains=false` skips the certificate logs, `-thirdparty=false` skips the outside hosts the homepage loads, `-extended` adds SSH,
email-client ports and DNS over TLS on the name servers, `-nts HOST` and
`-resolver HOST` test a time server and a resolver.

`-state FILE` remembers each domain's score between runs; with
`-alert-drop N` a fall of N points or more prints an alert, posts it to
`-webhook` (Slack, Teams, Google Chat; or env `PQ_WEBHOOK`) and exits 3.

Exit code is 0 when every domain is ready, 1 when any isn't, 2 when a domain
couldn't be checked at all, 3 when a score dropped. That makes it easy to
drop into cron or CI.

## Run it from GitHub

Go to **Actions → check → Run workflow**, type one or more domains, and the
results appear on the run's summary page. A `report.json` is attached too.

Email checks need outbound port 25. GitHub's runners allowed it in testing,
but if a run shows "Couldn't check" for email, run pq on your own server.

## Watch your own domains every week

Add a repository variable named `PQ_DOMAINS` (Settings → Secrets and variables
→ Actions → Variables) with your domains, separated by spaces. The `monitor`
workflow checks them every Monday and fails when any isn't fully ready or a
score dropped, and GitHub emails you about failed scheduled runs. Scores are
kept between runs in the Actions cache. Optionally set `PQ_ALERT_DROP`
(points, default 5) as a variable and `PQ_WEBHOOK` as a secret to get the
alert in Slack, Teams or Google Chat too. Your domain list stays out of the
code.

## Leaderboard

`pq leaderboard -out data/leaderboard.json` checks the top 1,000 sites of
the latest [Tranco](https://tranco-list.eu) research list (or `-list FILE`),
three at a time, web, mail and DNS only, with the per-server connection cap
on. `serve -data data` shows the result at `/leaderboard.html`. pq.akcin.net
runs it weekly from a systemd timer.

`/compare.html` compares up to four domains side by side.

## Run it as a website

For production, let pq serve HTTPS itself. It prefers the hybrid
post-quantum group `X25519MLKEM768`, falls back to classical groups for older
browsers, sends HSTS, and picks up renewed certificates without a restart:

```sh
./pq serve -listen :443 -http-redirect :80 \
  -tls-cert /etc/letsencrypt/live/example.com/fullchain.pem \
  -tls-key  /etc/letsencrypt/live/example.com/privkey.pem
```

To run it behind a reverse proxy instead, [deploy/pq-ready.service](deploy/pq-ready.service)
is a locked-down systemd unit: its own user, read-only system, no extra
privileges, and write access to its data folder only.

Then check your own deployment with the tool itself:
`./pq check example.com`. A tool that grades post-quantum readiness
should pass its own test.

For local testing, plain HTTP is fine: `./pq serve -listen :8080`.
If you put a reverse proxy in front instead, make sure the proxy offers
`X25519MLKEM768`, and confirm it with `pq check`. Caddy 2.10 and later
does this by default. pq.akcin.net runs this way:

```
pq.akcin.net {
	header Strict-Transport-Security "max-age=31536000"
	reverse_proxy 127.0.0.1:8080
}
```

```sh
./pq serve -listen 127.0.0.1:8080 -trust-proxy -cors-origin https://example.com
```

With `-trust-proxy`, the visitor address comes from the last
`X-Forwarded-For` entry (the one your proxy added), so a forged header can't
dodge the rate limits.

Flags for `serve`:

- `-listen` address (default `:8080`)
- `-tls-cert`, `-tls-key` serve HTTPS with post-quantum key exchange
- `-http-redirect` also listen on this address (e.g. `:80`) and redirect to HTTPS
- `-cors-origin` let a page on another site call the API (used by https://mehmet.akcin.net/pq)
- `-rate` checks per client IP per minute (default 6)
- `-trust-proxy` read the client IP from `X-Forwarded-For` (only behind your own proxy)
- `-allow-private` let it test private/loopback addresses (testing only)
- `-trusted-nets` networks, separated by commas, whose firewalls trust this server (see [Abuse protection](#abuse-protection))
- `-data DIR` keep score history (`history.jsonl`) and serve the leaderboard from here
- `-public-url` the address pages are shared from, for share-card links (default: from the request)

API: `GET /api/check?domain=example.com`, with `subdomains=0`, `thirdparty=0`, `extended=1`,
`nts=HOST` and `resolver=HOST` as options. These never start a check:
`GET /api/cbom?domain=…` (the last result as CycloneDX), `GET /api/history?domain=…`
(past scores from standard checks), `GET /api/leaderboard`, `GET /api/version`,
and `GET /og/example.com.png` (the 1200×630 share card; links to
`/?d=example.com` carry it in their Open Graph tags). `GET /badge/example.com.svg`
only ever re-checks a domain someone has already checked (see Badge below).

### Search engines and AI crawlers

The server fills in each page's head as it is served (`seo.go`): canonical and
`hreflang` links, share tags, JSON-LD, and the title and description in the
language asked for by `?lang=`. It also builds `/sitemap.xml` and serves
`/robots.txt` and `/llms.txt`, all with the address from `-public-url`. Pages
keep one `<title>` and `<meta name="description">` each; translations for them
go in `web/lang/` like any other text.

## Abuse protection

A public checker opens connections to whatever domain someone types in, so
it must not become a way to flood someone else's servers. Saved results
are always free; the limits below apply only to new scans.

- **Shared results.** A finished check is reused by every visitor for
  5 minutes, and identical checks running at the same time share one scan.
- **Per destination.** The guarded dialer shares a token bucket across
  one IPv4 address or IPv6 /64. Its burst and refill rate are controlled
  by `-target-rate` (default 40 tokens, refilling at 40 per minute).
- **Per domain.** The primary name and optional NTS and resolver targets
  consume one reservation per distinct registered domain per new check
  (`-target-hourly`, default 12 per hour). The Public Suffix List supplies
  the boundary. Reservations are all-or-nothing.
- **Per visitor.** `-rate` (default 4) new checks a minute and `-hourly`
  (default 30) an hour per client IP.
- **Whole checker.** At most `-max-concurrent` (default 6) scans at once;
  others wait up to 20 seconds, then get "busy".
- **Proof of work.** A single-use puzzle (`-pow-bits`, default 18)
  adds computation per request. Automation can solve it too. Keep
  visitor and target limits enabled.
- **The server's own network.** A checker often sits inside a firewall, so
  it can reach ports the public can't. On the server itself, and on the
  networks in `-trusted-nets`, only ports 443 and 25 are tested. The
  command-line tool has no such limit.
- **Replies from tested servers** are read up to a fixed size, and long text
  is shortened before it is kept.
- Private and reserved addresses are never contacted, nothing logs in or
  sends mail, and network errors are retried at most once.

API clients get `428` with a `challenge` and `bits`: find a `nonce` such
that `sha256(challenge + ":" + nonce)` starts with `bits` zero bits, then
repeat the request with `&challenge=...&nonce=...`. A page on another site
(`-cors-origin`) does the same.

Caching: a finished check is shared by every visitor for 5 minutes (the
response has `cached`, `age_seconds` and `refresh_in_seconds`), and two
requests for the same domain at the same time share one scan. Each server's
probe results are kept for 5 minutes too, so a host that many sites load is
tested once. Subdomain names from the certificate logs are kept for 6 hours,
and the last good list is reused for up to a day if the logs rate-limit us.
Network errors are retried once.

Badge: every result offers a piece of HTML for the owner's own website. It shows `GET /badge/example.com.svg` (the score, with a green check mark when the domain is ready) linked to the full result. The badge is drawn from the latest standard check in the score history, so it survives restarts. When a displayed badge is more than a week old the domain is checked again in the background, at most once a day; after 30 days without a fresh check it reads "check expired". A domain nobody has checked is never scanned from the badge.

Docker: `docker build -t pq . && docker run -p 8080:8080 pq`

## Deployment notes

- **Outbound port 25 must be open** for the email check. AWS, GCP, Azure and
  most home ISPs block it.
- Needs Go 1.27.5 or newer, for its security fixes. With `GOTOOLCHAIN=auto` (the default) an older Go downloads it.
- The subdomain check reads https://crt.sh and https://api.certspotter.com, so the server needs outbound HTTPS to them.
- DNSSEC lookups go to Google (8.8.8.8) and Quad9 (9.9.9.9).
- Every outbound connection is refused if it resolves to a private or reserved
  address, so the tool can't be pointed at your internal network. If your
  firewalls let this server into networks with public addresses, list those
  in `-trusted-nets`.
- `deploy/pq-ready.service` caps the service's memory, so a problem in the
  checker can't take down anything else on the machine.

## Tests

```sh
go test ./...
```

The tests start local TLS, SMTP and SSH servers with and without ML-KEM
support, including one that supports it but prefers classical, and check that
each one is classified correctly. They check the hand-built ClientHello against
Go's TLS 1.3 server, fuzz the ServerHello parser and every parser that reads bytes from a tested server (`go test -fuzz FuzzParsers`), replay replies that once crashed the checker, send it endless and oversized replies, and check the fix advice. They also check that the checker's own
HTTPS server accepts post-quantum key exchange.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

You're free to use, change and redistribute it, commercially too. If you
redistribute it or build on it, keep the NOTICE file and credit:

> PQ Ready by Mehmet Akcin — https://github.com/mhmtkcn/pq

CLI webhook destinations require HTTPS, do not follow redirects, and omit endpoint URLs from delivery errors. Keep webhook secrets in the PQ_WEBHOOK environment variable rather than process arguments.

## Project information

Project overview: [PQ Ready](https://mehmet.akcin.net/tools/pq/), an open-source project by [Mehmet Akcin](https://mehmet.akcin.net/).
