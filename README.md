# PQ Ready

Type in a domain and find out whether its website, email and DNS are ready for
post-quantum cryptography. Works as a website or as a command-line script.
One Go binary, no dependencies outside the standard library.

**Try it:** https://pq.akcin.net

## Post-quantum status

**Ready.** PQ Ready's own website and API are served over TLS 1.3 with the
hybrid X25519 + ML-KEM-768 key exchange, and it checks itself with the same
test it runs on everyone else.

Not post-quantum yet: the TLS certificate signature (ECDSA or RSA, until public
certificate authorities issue post-quantum certificates).

## What it checks

| Check | How | Counts toward verdict |
|---|---|---|
| Website | TLS to `domain:443` and `www.domain:443` like a browser (post-quantum and classical offered together), plus one handshake offering **only** `X25519MLKEM768`. Supported but not chosen = partly ready | Yes |
| Website extras | ML-KEM-1024 for CNSA 2.0 (pure and P-384 hybrid), TLS 1.0/1.1, HSTS, server software and CDN | Shown, with fixes |
| Every server behind the name | Each A/AAAA address (IPv4 and IPv6, up to 8) is offered only `X25519MLKEM768`, so a load-balancer node that was never upgraded can't hide behind a good one | Yes (downgrades Ready to Partly ready) |
| RSA key exchange | TLS 1.2 `TLS_RSA_WITH_*` suites have no forward secrecy: whoever later breaks the certificate's RSA key decrypts every recorded session | Warning, with fix |
| HTTP/3 | Whether the site advertises QUIC (same TLS 1.3 key exchange) | Shown |
| Third parties | Outside hosts the homepage HTML loads (scripts first, then frames, styles, images), up to 8, same post-quantum test | No (other companies run them) |
| Subdomains | Names from Certificate Transparency logs (crt.sh, Cert Spotter fallback); up to 10 live ones, login/API/VPN/mail first | Yes (on by default) |
| Email | STARTTLS on port 25 for up to 3 MX hosts, same tests | Yes |
| Email downgrade protection | MTA-STS policy mode and DNSSEC-validated DANE TLSA | Warning |
| DNS | DNSSEC algorithms, chain of trust, smallest RSA key, SHA-1 algorithms, NSEC3 iterations | No (no PQ DNSSEC algorithm exists yet) |
| SSH *(opt-in)* | Key exchanges offered on port 22 (`mlkem768x25519-sha256`, `sntrup761x25519`) | Yes |
| Email clients *(opt-in)* | IMAPS, POP3S, submission (465/587) from SRV records, your mail provider, or `imap.`/`smtp.`/`mail.` | Yes |
| Name servers *(opt-in)* | DNS over TLS on port 853 (RFC 9539) | No |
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
| Each optional probe | 5 | SSH, mail clients, NTS, resolver, when you run them |

Parts that don't apply (no mail, no subdomains, probes not run, or
couldn't be checked) are left out, and the score is scaled to 100 over
the rest. Grades: A+ 95+, A 85+, B 70+, C 50+, D 30+, F below.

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

## Run it as a script

```sh
go build -o pqready .
./pqready check example.com
./pqready check -format markdown example.com example.org
./pqready check -format json example.com > report.json
./pqready check -format csv -extended example.com example.org > report.csv
./pqready check -nts time.example.com -resolver dns.example.com example.com
```

Flags: `-subdomains=false` skips the certificate logs, `-thirdparty=false` skips the outside hosts the homepage loads, `-extended` adds SSH,
email-client ports and DNS over TLS on the name servers, `-nts HOST` and
`-resolver HOST` test a time server and a resolver.

Exit code is 0 when every domain is ready, 1 when any isn't, 2 when a domain
couldn't be checked at all. That makes it easy to drop into cron or CI.

## Run it from GitHub

Go to **Actions → check → Run workflow**, type one or more domains, and the
results appear on the run's summary page. A `report.json` is attached too.

Email checks need outbound port 25. GitHub's runners allowed it in testing,
but if a run shows "Couldn't check" for email, run pqready on your own server.

## Watch your own domains every week

Add a repository variable named `PQ_DOMAINS` (Settings → Secrets and variables
→ Actions → Variables) with your domains, separated by spaces. The `monitor`
workflow checks them every Monday and fails when any isn't fully ready, and
GitHub emails you about failed scheduled runs. Your domain list stays out of
the code.

## Run it as a website

For production, let pqready serve HTTPS itself. It prefers the hybrid
post-quantum group `X25519MLKEM768`, falls back to classical groups for older
browsers, sends HSTS, and picks up renewed certificates without a restart:

```sh
./pqready serve -listen :443 -http-redirect :80 \
  -tls-cert /etc/letsencrypt/live/example.com/fullchain.pem \
  -tls-key  /etc/letsencrypt/live/example.com/privkey.pem
```

Then check your own deployment with the tool itself:
`./pqready check example.com`. A tool that grades post-quantum readiness
should pass its own test.

For local testing, plain HTTP is fine: `./pqready serve -listen :8080`.
If you put a reverse proxy in front instead, make sure the proxy offers
`X25519MLKEM768`, and confirm it with `pqready check`. Caddy 2.10 and later
does this by default. pq.akcin.net runs this way:

```
pq.akcin.net {
	header Strict-Transport-Security "max-age=31536000"
	reverse_proxy 127.0.0.1:8080
}
```

```sh
./pqready serve -listen 127.0.0.1:8080 -trust-proxy -cors-origin https://example.com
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

API: `GET /api/check?domain=example.com`, with `subdomains=0`, `thirdparty=0`, `extended=1`,
`nts=HOST` and `resolver=HOST` as options.

## Abuse protection

A public checker opens connections to whatever domain someone types in, so
it must not become a way to flood someone else's servers. Saved results
are always free; the limits below apply only to new scans.

- **Shared results.** A finished check is reused by every visitor for
  5 minutes, and identical checks running at the same time share one scan.
- **Per target server.** Every outbound connection goes through one
  limiter: at most `-target-rate` (default 40) connections a minute to any
  single IP address, whatever names point at it and however many checks
  run. Probes over the limit are skipped and reported as skipped.
- **Per target domain.** At most `-target-hourly` (default 12) new checks
  an hour per registered domain, subdomains included, from all visitors.
- **Per visitor.** `-rate` (default 4) new checks a minute and `-hourly`
  (default 30) an hour per client IP.
- **Whole checker.** At most `-max-concurrent` (default 6) scans at once;
  others wait up to 20 seconds, then get "busy".
- **CAPTCHA.** New checks need proof that a person asked. By default
  that's a proof-of-work puzzle (`-pow-bits`, default 18): the page solves
  it in well under a second, it needs no third-party service and tracks
  nobody, and each puzzle works once.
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

Badge: `GET /badge/example.com.svg` shows the latest standard check of that
domain. It never starts a check itself.

Docker: `docker build -t pqready . && docker run -p 8080:8080 pqready`

## Deployment notes

- **Outbound port 25 must be open** for the email check. AWS, GCP, Azure and
  most home ISPs block it.
- Needs Go 1.25 or newer (`X25519MLKEM768` arrived in 1.24; 1.25 reports which group was negotiated).
- The subdomain check reads https://crt.sh and https://api.certspotter.com, so the server needs outbound HTTPS to them.
- DNSSEC lookups go to Google (8.8.8.8) and Quad9 (9.9.9.9).
- Every outbound connection is refused if it resolves to a private or reserved
  address, so the tool can't be pointed at your internal network.

## Tests

```sh
go test ./...
```

The tests start local TLS, SMTP and SSH servers with and without ML-KEM
support, including one that supports it but prefers classical, and check that
each one is classified correctly. They check the hand-built ClientHello against
Go's TLS 1.3 server, fuzz the ServerHello parser, and check the fix advice. They also check that pqready's own
HTTPS server accepts post-quantum key exchange.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

You're free to use, change and redistribute it, commercially too. If you
redistribute it or build on it, keep the NOTICE file and credit:

> PQ Ready by Mehmet Akcin — https://github.com/mhmtkcn/pqready
