// Package fingerprint sends a filtered summary of observed requests to the AOF
// fingerprint API, which names the attack framework behind them. It is best
// effort: it never blocks a request or changes a response.
package fingerprint

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	defaultURL = "https://fingerprint.aoftracker.org/v1/sessions"
	window     = 300  // seconds in one session
	batchSize  = 64   // events per upload
	maxEvents  = 2000 // events per session, far more than a verdict needs
)

// Event is what leaves the server for one request. It has no address, query
// string, cookie, credential or body.
type Event struct {
	Kind    string              `json:"kind"`
	Ts      float64             `json:"ts"`
	Target  string              `json:"target"`
	Method  string              `json:"method"`
	Path    string              `json:"path"`
	Headers map[string][]string `json:"headers"`
	JA4     string              `json:"ja4,omitempty"`
}

var keepValues = map[string]bool{
	"user-agent": true, "accept": true, "accept-encoding": true, "accept-language": true,
	"content-type": true, "sec-fetch-mode": true, "sec-fetch-dest": true,
}

// filterHeaders keeps every name, and the values of a few that describe the client.
func filterHeaders(h http.Header) map[string][]string {
	out := make(map[string][]string, len(h))
	for name, values := range h {
		name = strings.ToLower(name)
		out[name] = []string{}
		if keepValues[name] {
			for _, v := range values {
				out[name] = append(out[name], v[:min(len(v), 512)])
			}
		}
	}
	return out
}

func newEvent(host string, r *http.Request, now time.Time) Event {
	return Event{
		Kind: "http_request", Ts: float64(now.UnixMilli()) / 1000, Target: host, Method: r.Method,
		Path: r.URL.Path[:min(len(r.URL.Path), 1024)], Headers: filterHeaders(r.Header), JA4: clientJA4(r.Context()),
	}
}

func enabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("AOF_FINGERPRINT_ENABLED"))) {
	case "false", "0", "no", "off":
		return false
	}
	return true
}

type job struct {
	session string
	event   Event
}

type Sender struct {
	base, key string
	client    *http.Client
	enc       *zstd.Encoder
	jobs      chan job
	stop      chan struct{}
	done      chan struct{}
}

// New returns nil when there is no key or fingerprinting is turned off. A nil
// Sender is valid and does nothing. Callers must not create one in shadow mode.
func New(key string) (*Sender, error) {
	if key == "" || !enabled() {
		return nil, nil
	}
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("AOF_FINGERPRINT_URL")), "/")
	if base == "" {
		base = defaultURL
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, errors.New("fingerprint encoder unavailable")
	}
	s := &Sender{
		base: base, key: key, enc: enc,
		client: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		jobs:   make(chan job, 1024), stop: make(chan struct{}), done: make(chan struct{}),
	}
	go s.loop()
	return s, nil
}

// SourceID identifies one address to this installation only. Reports carry the
// same ID, which is how a name reaches the indicator it belongs to.
func (s *Sender) SourceID(ip netip.Addr) string {
	if s == nil {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(s.key))
	mac.Write([]byte("aof-source|" + ip.Unmap().String()))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// Observe queues one request. It drops the event when the queue is full.
func (s *Sender) Observe(host string, ip netip.Addr, r *http.Request) {
	if s == nil {
		return
	}
	now := time.Now()
	session := s.SourceID(ip) + "." + strconv.FormatInt(now.Unix()/window, 10)
	select {
	case s.jobs <- job{session, newEvent(host, r, now)}:
	default:
	}
}

// Stop sends what is queued and returns. Handlers may still call Observe.
func (s *Sender) Stop() {
	if s == nil {
		return
	}
	close(s.stop)
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
	}
}

type session struct {
	pending  []Event
	sent     int
	complete bool
	last     time.Time
}

func (s *Sender) loop() {
	defer close(s.done)
	sessions := make(map[string]*session)
	add := func(j job) {
		c := sessions[j.session]
		if c == nil {
			c = &session{}
			sessions[j.session] = c
		}
		c.last = time.Now()
		if c.complete || c.sent+len(c.pending) >= maxEvents {
			return
		}
		c.pending = append(c.pending, j.event)
		if len(c.pending) >= batchSize {
			s.flush(j.session, c)
		}
	}
	flush := func() {
		for id, c := range sessions {
			if len(c.pending) > 0 {
				s.flush(id, c)
			} else if time.Since(c.last) > 2*window*time.Second {
				delete(sessions, id)
			}
		}
	}
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case j := <-s.jobs:
			add(j)
		case <-ticker.C:
			flush()
		case <-s.stop:
			for {
				select {
				case j := <-s.jobs:
					add(j)
					continue
				default:
				}
				flush()
				return
			}
		}
	}
}

func (s *Sender) flush(id string, c *session) {
	c.sent += len(c.pending)
	c.complete = s.send(id, c.pending)
	c.pending = nil
}

// send reports whether the API has its answer and needs no more events.
func (s *Sender) send(id string, events []Event) bool {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	for _, ev := range events {
		if enc.Encode(ev) != nil {
			return false
		}
	}
	req, err := http.NewRequest(http.MethodPost, s.base+"/"+id+"/events", bytes.NewReader(s.enc.EncodeAll(raw.Bytes(), nil)))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer "+s.key)
	res, err := s.client.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	var result struct {
		Stop bool `json:"stop"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&result) != nil {
		return false
	}
	return result.Stop
}
