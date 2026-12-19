# AOF honeypot for Go and Linux

[AOF Tracker](https://aoftracker.org/) · [Report API](https://aoftracker.org/docs#reports) · [Cloudflare decoy](https://github.com/AOF-Tracker/aof-honeypot-cloudflare) · [Existing-site integration](https://github.com/AOF-Tracker/aof-honeypot-js)

Run a standalone decoy on a dedicated host. The Go server presents a rotating, fictional catalog with search, bookmarks and detail pages. It scores how clients interact with the site, logs JSON events and can send alerts to AOF Tracker. Static assets are bundled in the binary.

## Quickstart

Install Git, Go 1.25 or later and Make. The server uses only the Go standard library.

```sh
git clone https://github.com/AOF-Tracker/aof-honeypot-go.git
cd aof-honeypot-go
umask 077
./quickstart.sh > events.jsonl
```

Open [the local catalog](http://127.0.0.1:8080/). Try searching or bookmarking an item. Normal activity should remain at `observe`. In another terminal, inspect a snapshot with `./dist/aof report < events.jsonl` or follow events with `tail -F events.jsonl`. Stop with Ctrl+C.

## Report alerts to AOF Tracker

[Register](https://aoftracker.org/#access) with the honeypot source type, verify your email and [request API approval](https://aoftracker.org/#keys). After approval, generate a key. Load `AOF_API_KEY` from your server's secret manager before starting or deploying. The account controls the source classification.

**A configured key enables submission by default.** With no key, a fresh installation only logs events. When a source window first reaches **alert** (60 points), the server submits the public source IP for [immediate publication](https://aoftracker.org/docs#reports). Visits, reviews, loopback, private and documentation addresses do not qualify.

The server sends `POST https://aoftracker.org/api/v1/reports` with bearer authentication. Each observation includes the IP and its type, UTC observation time, detector score as confidence, generic framework `AOF` and tags `behavioral`, `hunt-only` and `aof-go`. The payload omits the host site, request path, cookies, user agent, product claims and visitor identifiers. The IP itself is shared, so confirm that your deployment allows this before setting the key.

HTTP 202 confirms that AOF Tracker processed the batch. Valid reports publish immediately. Each sensor contributes one sighting per IP in each ten-minute UTC window. Repeat alerts extend the time range. New unique indicators may also appear in the public aoftracker.org VirusTotal collection. Enable uploads only for observations you can share publicly.

On Linux, set a separate random `AOF_SENSOR_SECRET` per installation when multiple sensors share a reporter account. Generate it once with `openssl rand -hex 32` and keep it in the server’s secret store across restarts. The collector sends only a per-IP token. Without this setting the service counts one sensor per reporter and implementation for each IP.

A match can come from a crawler or shared address. Check it against your own telemetry before taking action.

Delivery is best effort. The Go sender uses a bounded in-memory queue and batches up to 50 alerts. Failures are logged without request bodies or keys. The sender pauses after HTTP 429. There is no durable retry queue. For HTTP 401, check the approved key and restart or redeploy after replacing it.

## Deploy on Linux

1. Run `make linux` to build `dist/aof-linux-amd64` and `dist/aof-linux-arm64`. Install the matching executable as an unprivileged service on a dedicated host with current CA certificates.
2. Generate `AOF_SECRET` once with `openssl rand -hex 32`. Supply it and the optional `AOF_API_KEY` through protected service environment settings. Keep the listener on loopback behind a TLS proxy. Allow HTTPS access to the API for reporting.
3. When Nginx runs on the same host, set `AOF_PROXY_IP=127.0.0.1` and use this location in the dedicated server block. Only trust a proxy that overwrites both headers from verified connection data.

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Restrict ingress to the proxy, reject unexpected hosts and verify any upstream CDN address handling. Keep the decoy separate from production networks, credentials and cookies. Cap traffic and logs. The process holds at most 8,192 active source windows. Use source affinity with multiple replicas. A restart clears history.

### Docker

```sh
make container
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --memory=192m --pids-limit=96 -p 127.0.0.1:8080:8080 \
  -e AOF_SECRET -e AOF_API_KEY -e AOF_PROXY_IP aof:local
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
| `AOF_PROXY_IP` | Empty | Trust exactly this proxy peer to overwrite X-Real-IP and X-Forwarded-Proto. Otherwise the socket peer is used. |

## Reading events

The detector uses up to 64 recent dynamic observations in the last 60 seconds of a ten-minute source window. The source ID is keyed and changes each window. Static assets, HEAD and declared prefetch contribute no points. Browser receipts supply context only. The table gives initial heuristic weights, applied once per reason while the evidence is present.

| Evidence | Points | Interpretation |
| --- | ---: | --- |
| inactive_link | 35 | Retrieved an issued reference from an inert HTML fragment |
| script_reference | 35 | Retrieved the issued feed reference in the application script |
| linked_manifest | 35 | Followed a subsequent reference issued by either resource |
| distinct_misses | 30 | Six or more distinct paths returned 404 |
| query_variation | 30 | Eight or more distinct queries on one path, excluding normal controls |
| repeated_rejections | 30 | At least 12 client errors with breadth across paths, queries or methods |
| method_variation | 20 | At least three methods with three or more client errors |
| path_breadth | 15 | At least 16 distinct paths |
| request_burst | 15 | At least 12 requests in five seconds |

Scores are capped at 100. Review starts at 30 and alert starts at 60. The first rise to a new level above the previous window peak sets `escalated`. The score is a triage aid, never a probability or a blocking decision. A crawler or link inspection service can produce an alert. Slow clients, rotating addresses and clients that use only visible features can go unnoticed. Traffic behind a shared address can be combined.

The post-processing function in [attribution.go](internal/site/attribution.go) reads product signatures. It labels explicit Strix, PentAGI and ARTEX product tokens in the client-supplied user agent. Anyone can supply or omit them. The label is saved as `unverified_product`. The app omits the raw user agent, IP, request path, query values, cookies and request bodies from its events. Temporary history uses keyed path and query identifiers. It never runs input, proxies requests or asks for credentials.

## Development

Run `make test` for Go vet, race checks and simulated API submissions. With Node.js 24 and Chrome installed, run `npm ci && make check` for desktop and mobile tests. Set `CHROME` to use another Chromium binary. Tests intercept outbound reports. The [Go license](GO-LICENSE) applies to the Go runtime. See [security reporting](SECURITY.md).
