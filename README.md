# AOF honeypot for Go and Linux

[AOF Tracker](https://aoftracker.org/) · [Report API](https://aoftracker.org/docs#reports) · [Cloudflare decoy](https://github.com/AOF-Tracker/aof-honeypot-cloudflare) · [Existing-site integration](https://github.com/AOF-Tracker/aof-honeypot-js)

Run a standalone decoy on a dedicated host. The Go server presents a rotating, fictional catalog with search, bookmarks and detail pages. It scores how clients interact with the site, logs JSON events and can send alerts to AOF Tracker. Static assets are bundled in the binary.

**Try it privately.** Set `AOF_MODE=shadow` before starting or deploying. This runs the complete detector with uploads disabled, even if a key is present. Without a key, events stay with your collector. See [what qualifies](#what-qualifies) before turning on sharing.

## Install

[Register](https://aoftracker.org/#access), verify your email and wait for approval. Then log in and open [Honeypots](https://aoftracker.org/honeypot). Under **Linux server**, create an install command and run it on a dedicated Linux server with systemd:

```sh
curl -fsSL https://aoftracker.org/install.sh | sudo sh -s -- --key aof_... --domain portal.example.org
```

That is the whole setup. The key belongs to this server alone. The installer checks it, verifies the download against a pinned SHA-256 hash and starts a locked-down service on ports 80 and 443. Reporting and [framework identification](#framework-identification) are on from the start.

| Option | Meaning |
| --- | --- |
| `--domain a.example,b.example` | Hostnames that point at this server. Each gets a Let's Encrypt certificate on its first visit. Without one, HTTPS uses a self-signed certificate. |
| `--exclude 192.0.2.0/24` | Your own monitors and scanners. They are never reported. |
| `--shadow`, `--live` | Detect without sending anything, or report. Live is the default. |
| `--http-port`, `--https-port` | Other ports |
| `--uninstall` | Remove the service, its settings and its data |

Run the command again to upgrade or to change an option. Options you leave out keep their value, and a version that does not start is rolled back. Follow events with `journalctl -u aof-honeypot -o cat -f`.

Every [release](https://github.com/AOF-Tracker/aof-honeypot-go/releases) has checksums and build provenance. Check a download with `gh attestation verify aof-linux-amd64 --repo AOF-Tracker/aof-honeypot-go`, or build the same bytes with the Go version named in [the release workflow](.github/workflows/release.yml) and `make release VERSION=...`.

## Run from source

Install Git, Go 1.26 or later and Make.

```sh
git clone https://github.com/AOF-Tracker/aof-honeypot-go.git
cd aof-honeypot-go
umask 077
AOF_MODE=shadow ./quickstart.sh > events.jsonl
```

Open [the local catalog](http://127.0.0.1:8080/). Try searching or bookmarking an item. Normal activity should remain at `observe`. In another terminal, inspect a snapshot with `./dist/aof report < events.jsonl` or follow events with `tail -F events.jsonl`. Stop with Ctrl+C.

## Report alerts to AOF Tracker

[Register](https://aoftracker.org/#access) with the honeypot source type, verify your email and [request API approval](https://aoftracker.org/#keys). After approval, generate a key. Load `AOF_API_KEY` from your server's secret manager before starting or deploying. The account controls the source classification.

Set `AOF_MODE=live` and supply `AOF_API_KEY` to publish qualifying alerts. A configured key defaults to live sharing when the mode is unset. Restart or redeploy to change modes. Shadow events stay local and never enter a replay queue. Check the active mode after a redeploy.

The server sends `POST https://aoftracker.org/api/v1/reports` with bearer authentication. Each observation includes the IP and its type, UTC observation time, detector score as confidence, framework `AOF` and tags `behavioral`, `hunt-only` and `aof-go`. It also carries the keyed hash described in [framework identification](#framework-identification). The report omits the host site, request path, cookies, user agent and submitted values. The IP itself is shared, so confirm that your deployment allows this before setting the key.

HTTP 202 confirms that AOF Tracker processed the batch. Valid reports publish immediately. Each sensor contributes one sighting per IP in each ten-minute UTC window. Repeat alerts extend the time range. New unique indicators may also appear in the public aoftracker.org VirusTotal collection and LevelBlue OTX pulse. Enable uploads only for observations you can share publicly.

On Linux, set a separate random `AOF_SENSOR_SECRET` per installation when multiple sensors share a reporter account. Generate it once with `openssl rand -hex 32` and keep it in the server’s secret store across restarts. The collector sends only a per-IP token. Without this setting the service counts one sensor per reporter and implementation for each IP.

An authorized tester can reproduce this behavior. Verify the context in your own telemetry before taking action.

Delivery is best effort. The Go sender uses a bounded in-memory queue and batches up to 50 alerts. Failures are logged without request bodies or keys. The sender pauses after HTTP 429. There is no durable retry queue. For HTTP 401, check the approved key and restart or redeploy after replacing it.

## Deploy by hand

1. Run `make linux` to build `dist/aof-linux-amd64` and `dist/aof-linux-arm64`. Install the matching executable as an unprivileged service on a dedicated host with current CA certificates.
2. Generate `AOF_SECRET` once with `openssl rand -hex 32`. Supply it and the optional `AOF_API_KEY` through protected service environment settings. Either set `AOF_TLS_ADDR` to serve HTTPS directly, or keep the listener on loopback behind a TLS proxy. A proxy hides the TLS handshake, which makes frameworks harder to identify. Allow HTTPS access to the API for reporting.
3. When Nginx runs on the same host, set `AOF_PROXY_IP=127.0.0.1` and use this location in the dedicated server block. Only trust a proxy that overwrites both headers from verified connection data.

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Nginx forwards the request headers and body by default. Keep both, because agents place decoy values in either. Restrict ingress to the proxy, reject unexpected hosts and verify any upstream CDN address handling. Keep the decoy separate from production networks, credentials and cookies. Cap traffic and logs. The process holds at most 8,192 active source windows. Use source affinity with multiple replicas. A restart clears history.

### Docker

```sh
make container
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --memory=192m --pids-limit=96 -p 127.0.0.1:8080:8080 \
  -e AOF_MODE -e AOF_EXCLUDE_CIDRS -e AOF_SECRET -e AOF_API_KEY -e AOF_PROXY_IP aof:local
```

The image runs as UID 65532 with a CA bundle for API calls. Check the actual proxy peer address inside the container before trusting forwarding headers.

## Site selection

| ID | Feature | List | Editorial | Full image |
| --- | --- | --- | --- | --- |
| Prints | 1 Offset | 6 Imprint | 11 Colorfield | 16 Print Union |
| Architecture | 2 Archway | 7 Siteplan | 12 Courtyard | 17 Threshold |
| Events | 3 Dayshift | 8 Local Hour | 13 Interval | 18 Side Stage |
| Workshops | 4 Handwork | 9 Benchroom | 14 Make Space | 19 Studio Index |
| Books | 5 Dogear | 10 Bookfold | 15 Paperback | 20 Flyleaf |

These are five collections combined with four layouts, using 60 original records. Each edition derives its order, identifiers and metadata from the configured key, host and time period. A signed, HTTP-only visit cookie pins the edition and carries a bookmark bit set for two hours from the first page. An old detail link may expire with the edition. Cookies are optional for browsing. Keep one stable secret across restarts to preserve visits. There is no remote content generation.

| Setting | Default | Meaning |
| --- | --- | --- |
| `AOF_SITES` | 20 | Cycle through the first 1–20 combinations. Each host gets a keyed starting position. |
| `AOF_SITE` | 0 | Set 1–20 to pin one combination, overriding the rotation pool. Content still refreshes. |
| `AOF_ROTATE_HOURS` | 24 | Period in hours, 1–8760, aligned to Unix time. Use short periods for dated programs. |
| `AOF_SECRET` | Random at native startup | At least 32 bytes. Use a fresh random key per deployment. |
| `AOF_ADDR` | 127.0.0.1:8080 | Native listener. The container listens on 0.0.0.0:8080 internally. |
| `AOF_TLS_ADDR` | Empty | HTTPS listener, such as `:443`. |
| `AOF_DOMAINS` | Empty | Hostnames to request certificates for. Needs ports 80 and 443. |
| `AOF_STATE_DIR` | Empty | Where certificates are kept. |
| `AOF_PROXY_IP` | Empty | Trust exactly this proxy peer to overwrite X-Real-IP and X-Forwarded-Proto. Otherwise the socket peer is used. |

## What qualifies

An alert needs **two kinds of evidence from one address within ten minutes**. The client has to use a value it could only have learned by reading a response, and it has to attack something. Scanners attack without reading. Browsers and crawlers do neither.

| Reading | Attacking |
| --- | --- |
| Sent the token found in a script | Rewrote the token's header or claims |
| Sent the record ID found in the unlinked archive | Sent the token somewhere it was not issued for |
| Sent the API key described in `robots.txt` or the API schema | Tried an operator-only action |
| Signed in with the password from the exposed `.env` file | Sent an injection, traversal or similar payload |
| | Requested three or more sensitive files, or failed two sign-ins |

A rewritten token or a sign-in with the exposed password shows both at once and qualifies in a single request.

| Observed behavior | Result |
| --- | --- |
| Page view, script download, HEAD or declared prefetch | No upload |
| Link traversal, repeated misses, an opened decoy file or client error signals | Local context or review, at most 55 points |
| Attack payloads, file sweeps or guessed sign-ins alone | Local review, 70 points |
| Use of an issued value alone | Local review, 75 points |
| Both kinds of evidence | Alert, 90 points. One per address in each ten-minute period. Can report in live mode. |

The collector looks for issued values in headers, cookies, query strings and the first 4 KB of the body, with any method. No value grants access. Restricted actions and sign-ins always fail. A score is a triage weight, not a probability, and no volume of scanner traffic can qualify.

**Issued values are tied to one address.** Each one is derived from `AOF_SECRET`, the host and the connecting address, so nothing is stored and cookies are not required. A value used from another address is logged as `canary_shared` and never counts. Nobody can frame a visitor by sending them a link. An agent that changes address between reading and using a value can be missed.

**A person can trigger an alert too.** Someone testing the site by hand can do everything an agent does. Verify the context before taking action.

The decoy answers at `/robots.txt`, `/sitemap.xml`, `/.env`, `/openapi.json`, `/api`, `/login` and a few common aliases. All content is synthetic. Issued values appear only in prose, never as a schema example, default or form value, because tools replay those automatically.

The [bundled address list](internal/site/crawlers.json) covers published [OpenAI](https://developers.openai.com/api/docs/bots), [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests) and [Bing](https://www.bing.com/toolbox/bingbot.json) crawler ranges. To refresh a pinned installation run `python3 scripts/update-crawlers.py` and rebuild or redeploy. The list has a check date and can go stale. It does not identify every scanner. Requests never trigger an external IP lookup. Set `AOF_EXCLUDE_CIDRS` to a comma-separated list of trusted monitor or test networks to exclude from reporting.

### Reading events

Each JSON event has a `source` that groups one address for up to four hours, or until it is quiet for 30 minutes. `reasons` lists the evidence. `techniques` names broad payload classes such as `sql_injection`. `outcome` is one of these:

| Outcome | Meaning |
| --- | --- |
| `token_accepted` | The issued token was used where it belongs |
| `evidence_incomplete` | An issued value was used, without the other kind of evidence |
| `qualified` | Both kinds of evidence joined |
| `replay` | More evidence in the ten minutes after an alert |
| `suppressed` | The evidence joined, but the source is excluded |

Events never contain addresses, submitted values, paths or user agents. In `AOF_MODE=shadow` the detector makes the same decisions and marks alerts `local_only=true`. Exclusions apply in both modes.

## Framework identification

In live mode the sensor also sends a summary of every request to AOF Tracker's fingerprint service, which compares it with known frameworks. A report starts with the generic `AOF` label and gets a framework's name only when the match is **confirmed**. Most sources are never named.

| Sent | Never sent |
| --- | --- |
| Time, hostname, method and path | IP address |
| Header names, and the values of `User-Agent`, `Accept`, `Accept-Encoding`, `Accept-Language`, `Content-Type`, `Sec-Fetch-Mode` and `Sec-Fetch-Dest` | Query strings, cookies, credentials and every other header value |
| A summary of the TLS handshake ([JA4](https://github.com/FoxIO-LLC/ja4)) | Request and response bodies |

Each address is replaced by a keyed hash that only your API key can produce. The service deletes the summary within about an hour and keeps the name of a confirmed match. Set `AOF_FINGERPRINT_ENABLED=0` to turn this off. Alerts work the same without it. Shadow mode sends nothing.

## Development

Run `make test` for Go vet, race checks and simulated API submissions. With Node.js 24 and Chrome installed, run `npm ci && make check` for desktop and mobile tests. Set `CHROME` to use another Chromium binary. Tests intercept outbound reports. The [Go license](GO-LICENSE) applies to the Go runtime. See [security reporting](SECURITY.md).
