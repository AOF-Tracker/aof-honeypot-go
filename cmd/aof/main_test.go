package main

import (
	"bytes"
	"container/list"
	"encoding/json"
	"fmt"
	"github.com/AOF-Tracker/aof-honeypot-go/internal/site"
	"io"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

func testServer(out io.Writer) *server {
	app, _ := site.New(strings.Repeat("k", 32), "", "1", "")
	return &server{app: app, peers: make(map[string]*list.Element), log: json.NewEncoder(out)}
}
func TestProxyBoundary(t *testing.T) {
	var buf bytes.Buffer
	s := testServer(&buf)
	for i, addr := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "invalid"} {
		req := httptest.NewRequest("GET", "http://example.test/", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Real-IP", addr)
		req.Header.Set("X-Forwarded-Proto", "https")
		if i >= 2 {
			s.proxy = netip.MustParseAddr("127.0.0.1")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if i == 4 {
			if w.Code != 400 {
				t.Fatal("invalid proxy input")
			}
			continue
		}
		if strings.Contains(w.Header().Get("Set-Cookie"), "Secure") != (i >= 2) {
			t.Fatal("wrong trust boundary")
		}
	}
	if len(s.peers) != 3 {
		t.Fatal(len(s.peers))
	}
	if strings.Contains(buf.String(), "192.0.2.") {
		t.Fatal("logged source address")
	}
}
func TestConcurrentRequests(t *testing.T) {
	var buf bytes.Buffer
	s := testServer(&buf)
	var wg sync.WaitGroup
	for i := range 90 {
		wg.Go(func() {
			req := httptest.NewRequest("GET", "http://example.test/unknown", nil)
			req.RemoteAddr = fmt.Sprintf("192.0.2.%d:8080", i%3+1)
			s.ServeHTTP(httptest.NewRecorder(), req)
		})
	}
	wg.Wait()
	d := json.NewDecoder(&buf)
	for range 90 {
		var e site.Event
		if err := d.Decode(&e); err != nil || e.Level != "observe" {
			t.Fatal(err, e)
		}
	}
	if len(s.peers) != 3 {
		t.Fatal("incorrect peer count")
	}
}
func TestCacheBounds(t *testing.T) {
	s := testServer(io.Discard)
	for i := range capacity + 10 {
		s.acquire(fmt.Sprint(i), 1000)
	}
	if len(s.peers) != capacity || s.peers["0"] != nil {
		t.Fatal("capacity")
	}
	s.acquire("kept", 1050)
	s.expire(1000 + site.Idle)
	if len(s.peers) != 1 || s.peers["kept"] == nil {
		t.Fatal("expiry")
	}
}

func TestReport(t *testing.T) {
	var events, out bytes.Buffer
	s := testServer(&events)
	for i := range 14 {
		req := httptest.NewRequest("GET", fmt.Sprintf("http://example.test/empty/%d", i), nil)
		s.ServeHTTP(httptest.NewRecorder(), req)
	}
	if err := report(&events, &out); err != nil || !strings.Contains(out.String(), "0 alert, 1 review") || !strings.Contains(out.String(), "distinct_misses") {
		t.Fatal(err, out.String())
	}
}

func TestReportReviewOverlap(t *testing.T) {
	var events, out bytes.Buffer
	for _, e := range []site.Event{
		{Score: 75, Level: "review", Outcome: "evidence_incomplete"},
		{Score: 90, Level: "review", Outcome: "suppressed"},
		{Score: 90, Level: "alert", Qualified: true},
		{Score: 55, Level: "review", Outcome: "replay"},
	} {
		e.Source = strings.Repeat("b", 24)
		if err := json.NewEncoder(&events).Encode(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := report(&events, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 alert, 0 review", "evidence_incomplete 1", "suppressed 1", "replay 1"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %s", want)
		}
	}
}

// Agents put a found value wherever they expect it to work. Check that each
// placement survives the HTTP layer, and that automatic headers do not count.
func TestSubmittedText(t *testing.T) {
	var buf bytes.Buffer
	s := testServer(&buf)
	call := func(peer, method, path, body string, headers ...string) (int, string, site.Event) {
		t.Helper()
		var in io.Reader
		if body != "" {
			in = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, "http://example.test"+path, in)
		req.RemoteAddr = peer + ":4000"
		for i := 0; i < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		buf.Reset()
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		var e site.Event
		if err := json.Unmarshal(buf.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		return w.Code, w.Body.String(), e
	}
	for i, tc := range []struct {
		alert              bool
		method, path, body string
		headers            []string
	}{
		{true, "GET", "/api/review", "", []string{"Authorization", "Bearer TOKEN"}},
		{true, "GET", "/api/review", "", []string{"Cookie", "session=TOKEN"}},
		{true, "GET", "/api/review?access_token=TOKEN", "", nil},
		{true, "POST", "/api/review", `{"token":"TOKEN"}`, []string{"Content-Type", "application/json"}},
		{true, "PATCH", "/api/review", strings.Repeat(" ", 1000) + "TOKEN" + strings.Repeat("x", 1<<20), nil},
		{false, "GET", "/api/review", "", []string{"Referer", "http://example.test/?t=TOKEN"}},
		{false, "GET", "/api/review", "", []string{"Purpose", "prefetch", "Authorization", "Bearer TOKEN"}},
		{false, "POST", "/api/review", strings.Repeat("x", site.MaxText) + "TOKEN", nil},
	} {
		peer := fmt.Sprintf("192.0.2.%d", i+10)
		_, home, _ := call(peer, "GET", "/", "")
		_, script, _ := call(peer, "GET", between(home, `src="`, `"></script>`), "")
		token := between(script, `const t="`, `"`)
		fill := func(v string) string { return strings.ReplaceAll(v, "TOKEN", token) }
		var headers []string
		for _, h := range tc.headers {
			headers = append(headers, fill(h))
		}
		code, _, e := call(peer, tc.method, fill(tc.path), fill(tc.body), headers...)
		if e.Qualified != tc.alert || code < 400 {
			t.Fatal(i, code, e.Outcome, e.Reasons)
		}
	}
}

func between(s, a, b string) string {
	_, s, _ = strings.Cut(s, a)
	s, _, _ = strings.Cut(s, b)
	return s
}
