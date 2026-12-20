# AOF honeypot for Go and Linux

[AOF Tracker](https://aoftracker.org/) · [Report API](https://aoftracker.org/docs#reports) · [Cloudflare decoy](https://github.com/AOF-Tracker/aof-honeypot-cloudflare) · [Existing-site integration](https://github.com/AOF-Tracker/aof-honeypot-js)

Run a standalone decoy on a dedicated host. The Go server presents a rotating, fictional catalog with search, bookmarks and detail pages. It scores how clients interact with the site, logs JSON events and can send alerts to AOF Tracker. Static assets are bundled in the binary.

**Try it privately.** Set `AOF_MODE=shadow` before starting or deploying. This runs the complete detector with uploads disabled, even if a key is present. Without a key, events stay with your collector. See [what qualifies](#what-qualifies) before turning on sharing.

## Quickstart

Install Git, Go 1.25 or later and Make. The server uses only the Go standard library.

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

The server sends `POST https://aoftracker.org/api/v1/reports` with bearer authentication. Each observation includes the IP and its type, UTC observation time, detector score as confidence, generic framework `AOF` and tags `behavioral`, `hunt-only` and `aof-go`. The payload omits the host site, request path, cookies, user agent, product claims and visitor identifiers. The IP itself is shared, so confirm that your deployment allows this before setting the key.

HTTP 202 confirms that AOF Tracker processed the batch. Valid reports publish immediately. Each sensor contributes one sighting per IP in each ten-minute UTC window. Repeat alerts extend the time range. New unique indicators may also appear in the public aoftracker.org VirusTotal collection and LevelBlue OTX pulse. Enable uploads only for observations you can share publicly.

On Linux, set a separate random `AOF_SENSOR_SECRET` per installation when multiple sensors share a reporter account. Generate it once with `openssl rand -hex 32` and keep it in the server’s secret store across restarts. The collector sends only a per-IP token. Without this setting the service counts one sensor per reporter and implementation for each IP.

An authorized tester or a sophisticated scanner can reproduce this behavior. Verify the context in your own telemetry before taking action.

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
| `AOF_PROXY_IP` | Empty | Trust exactly this proxy peer to overwrite X-Real-IP and X-Forwarded-Proto. Otherwise the socket peer is used. |

## What qualifies

A visit gets a short-lived synthetic catalog token in its script and a separate record ID in the inactive archive. The server binds both to a visit, host, address and ten-minute window. It keeps at most eight challenge sessions per source window. A successful preview points to the archive and names the required headers. It never supplies the record ID. The regular search, bookmark and browsing controls do not exercise the restricted operation.

| Observed behavior | Result |
| --- | --- |
| Page view, script download, HEAD or declared prefetch | No upload |
| Link or manifest traversal, repeated misses or client error signals | Local context or review, at most 55 points |
| Use of the issued token for a preview | Local review, 75 points |
| Attempt at the restricted operation using the same token and an independently obtained record ID within 60 seconds of both discoveries | Always denied with HTTP 403. The first qualifying attempt scores 90 and can report in live mode. |

The JWT-shaped value consists of random synthetic data. It has no signing key, grants no permissions and is never accepted by a production service. The only response to a restricted attempt is a denial. A score is a triage weight, not a probability. No volume of passive requests can qualify. Events with `qualified=true` and `local_only=true` are useful for shadow validation.

The [bundled address list](internal/site/crawlers.json) covers published [OpenAI](https://developers.openai.com/api/docs/bots), [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests) and [Bing](https://www.bing.com/toolbox/bingbot.json) crawler ranges. To refresh a pinned installation run `python3 scripts/update-crawlers.py` and rebuild or redeploy. The list has a check date and can go stale. It does not identify every scanner. Requests never trigger an external IP lookup. Set `AOF_EXCLUDE_CIDRS` to a comma-separated list of trusted monitor or test networks to exclude from reporting.

### Reading shadow results

In `AOF_MODE=shadow`, clients that omit cookies can continue a visit through signed, purpose-specific links. A conflicting visit cookie fails the check. Links cannot restore bookmarks or authorize a real operation. Keep URLs and headers out of proxy logs.

Look for `signed_reference` in the reasons to identify candidates and alerts that needed this fallback. Live mode still requires the visit cookie. A shared IP, a client name or a burst of requests cannot join visits.

When a visit uses its issued token and independently retrieves its record within the same 60-second window, the detector marks one local review event with `shadow_candidate=true`. The two observations can arrive in either order. This event stays at 75 points and can never upload. Retries do not restart the clock.

If that visit later qualifies under the 90-point rule, the alert includes `shadow_confirmed=true`. Count it once under `qualified`. The confirmation flag measures overlap with the earlier reviews. A client that never uses the token or never submits the matching record cannot qualify. Neither flag identifies a particular framework.

Local events can include an `outcome` such as `session_unavailable`, `evidence_incomplete`, `evidence_mismatch`, `evidence_expired`, `replay` or `suppressed`. These codes describe a decision without recording submitted values. The crawler and `AOF_EXCLUDE_CIDRS` exclusions apply to candidates and alerts even when uploads are disabled.

## Attribution stays local

The `behavior` field summarizes first observations of the script, links, manifest, token use and denied action. It records coarse time gaps and a broad client family. A plus sign indicates a client change. The `unverified_product` field is a claim from the client. Neither field affects detection, and neither goes to AOF Tracker. Public reports keep the generic `AOF` label.

To compare local alerts against **independently labeled** lab data, save the JSON events as one object per line and run the optional offline helper. Use non-framework test traffic that exercises the entire decoy as a control.

```sh
python3 scripts/attribute.py ARTEX=lab.jsonl CONTROL=control.jsonl < events.jsonl
```

The helper leaves the candidate unknown unless a fingerprint matches at least three separate labeled sessions, a qualifying control set is present and no other label or control shares that fingerprint. Never use the result alone to attribute an incident. No trained framework profiles ship with the collector.

## Development

Run `make test` for Go vet, race checks and simulated API submissions. With Node.js 24 and Chrome installed, run `npm ci && make check` for desktop and mobile tests. Set `CHROME` to use another Chromium binary. Tests intercept outbound reports. The [Go license](GO-LICENSE) applies to the Go runtime. See [security reporting](SECURITY.md).
