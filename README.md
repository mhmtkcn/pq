# PQ Ready

Type in a domain and find out whether its website, email and DNS are ready for
post-quantum cryptography. Works as a website or as a command-line script.
One Go binary, no dependencies outside the standard library.

## What it checks

| Service | How | Counts toward verdict |
|---|---|---|
| Website | TLS handshake to `domain:443` and `www.domain:443`, once offering **only** `X25519MLKEM768`, once offering classical groups | Yes |
| Email | Same test over SMTP STARTTLS on port 25, for up to 3 MX hosts | Yes |
| DNS | DNSKEY algorithms and the resolver's AD flag | No (no PQ DNSSEC algorithm exists yet) |

If the PQ-only handshake succeeds, that endpoint is protected against
harvest-now, decrypt-later. The classical handshake supplies the TLS version,
cipher and certificate details.

## Run it as a script

```sh
go build -o pqready .
./pqready check example.com
./pqready check -format markdown example.com example.org
./pqready check -format json example.com > report.json
```

Exit code is 0 when every domain is ready, 1 when any isn't, 2 when a domain
couldn't be checked at all. That makes it easy to drop into cron or CI.

## Run it from GitHub

Go to **Actions → check → Run workflow**, type one or more domains, and the
results appear on the run's summary page. A `report.json` is attached too.

Email checks need outbound port 25. GitHub's runners allowed it in testing,
but if a run shows "Couldn't check" for email, run pqready on your own server.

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
`X25519MLKEM768`, and confirm it with `pqready check`.

Flags for `serve`:

- `-listen` address (default `:8080`)
- `-tls-cert`, `-tls-key` serve HTTPS with post-quantum key exchange
- `-http-redirect` also listen on this address (e.g. `:80`) and redirect to HTTPS
- `-cors-origin` let a page on another site call the API (used by https://mehmet.akcin.net/pq)
- `-rate` checks per client IP per minute (default 6)
- `-trust-proxy` read the client IP from `X-Forwarded-For` (only behind your own proxy)
- `-allow-private` let it test private/loopback addresses (testing only)

Docker: `docker build -t pqready . && docker run -p 8080:8080 pqready`

## Deployment notes

- **Outbound port 25 must be open** for the email check. AWS, GCP, Azure and
  most home ISPs block it.
- Needs Go 1.24 or newer (that's when `X25519MLKEM768` landed in `crypto/tls`).
- DNSSEC lookups go to Google (8.8.8.8) and Quad9 (9.9.9.9).
- Every outbound connection is refused if it resolves to a private or reserved
  address, so the tool can't be pointed at your internal network.

## Tests

```sh
go test ./...
```

The tests start local TLS and SMTP servers with and without ML-KEM support and
check that each one is classified correctly. They also check that pqready's own
HTTPS server accepts post-quantum key exchange.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

You're free to use, change and redistribute it, commercially too. If you
redistribute it or build on it, keep the NOTICE file and credit:

> PQ Ready by Mehmet Akcin — https://github.com/mhmtkcn/pqready
