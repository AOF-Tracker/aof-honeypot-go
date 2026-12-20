package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/AOF-Tracker/aof-honeypot-go/internal/tracker"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

type captureTransport struct{ bodies [][]byte }

func (c *captureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != "https://aoftracker.org/api/v1/reports" {
		panic("unexpected destination")
	}
	body, _ := io.ReadAll(r.Body)
	c.bodies = append(c.bodies, body)
	return &http.Response{StatusCode: 202, Body: http.NoBody}, nil
}

func TestAlertIntegration(t *testing.T) {
	capture := new(captureTransport)
	original := http.DefaultTransport
	http.DefaultTransport = capture
	defer func() { http.DefaultTransport = original }()
	key := "aof_" + strings.Repeat("f", 64)
	var logs bytes.Buffer
	s := testServer(&logs)
	s.proxy = netip.MustParseAddr("127.0.0.1")
	t.Setenv("AOF_MODE", "live")
	t.Setenv("AOF_EXCLUDE_CIDRS", "")
	policy, err := tracker.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	s.policy = policy
	sender, err := s.policy.NewSender(key, "aof-go")
	if err != nil {
		t.Fatal(err)
	}
	s.sender = sender
	stop := s.sender.Stop
	host := "https://shop.example"
	// IPs are local test values only. All outgoing traffic is intercepted above.
	send := func(method, path, peer, forwarded string) string {
		req := httptest.NewRequest(method, host+path, nil)
		req.RemoteAddr = peer + ":2222"
		req.Header.Set("X-Real-IP", forwarded)
		req.Header.Set("X-Page-Event", "1")
		req.Header.Set("User-Agent", "artex/private")
		req.Header.Set("Cookie", "private=secret")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if strings.Contains(w.Body.String(), key) {
			t.Fatal("key exposed to client")
		}
		return w.Body.String()
	}
	for _, peer := range []string{"192.0.2.1", "127.0.0.1"} {
		for i := range 20 {
			send("GET", fmt.Sprintf("/missing/%d", i), peer, "1.1.1.1")
		}
	}
	if strings.Contains(logs.String(), `"qualified":true`) {
		t.Fatal("missing pages qualified")
	}
	exercise := func(ip, agent string, keepCookie bool) {
		cookie := ""
		call := func(method, path, token, id string, expected int) string {
			req := httptest.NewRequest(method, host+path, nil)
			req.RemoteAddr = "127.0.0.1:2211"
			req.Header.Set("User-Agent", agent)
			req.Header.Set("X-Real-IP", ip)
			req.Header.Set("Cookie", cookie)
			req.Header.Set("X-Catalog-Token", token)
			req.Header.Set("X-Record-ID", id)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, req)
			if w.Code != expected {
				t.Fatalf("expected %d, got %d", expected, w.Code)
			}
			if keepCookie && path == "/" {
				cookie = strings.Split(w.Header().Get("Set-Cookie"), ";")[0]
			}
			return w.Body.String()
		}
		field := func(body, re string) string {
			m := regexp.MustCompile(re).FindStringSubmatch(body)
			if len(m) != 2 {
				t.Fatal("missing field", re)
			}
			return m[1]
		}
		home := call("GET", "/", "", "", 200)
		code := call("GET", field(home, `src="(/assets/[^"]+\.js)"`), "", "", 200)
		token := field(code, `const t="([^"]+)"`)
		preview := field(code, `fetch\("(/preview/[^"]+)"`)
		archive := call("GET", field(home, `href="(/archive/[^"]+)"`), "", "", 200)
		record := field(archive, `"record":"([^"]+)"`)
		call("POST", preview, "other", "", 403)
		next := call("POST", preview, token, "", 200)
		export := field(next, `"export":"([^"]+)"`)
		call("POST", export, token, "other", 403)
		call("POST", export, token, record, 403)
		call("POST", export, token, record, 403)
		if strings.Contains(logs.String(), token) || strings.Contains(logs.String(), record) {
			t.Fatal("sensitive values logged")
		}
	}
	exercise("157.55.39.1", "browser", true)
	exercise("1.1.1.1", "artex-enrich/1.0", true)
	stop()
	if len(capture.bodies) != 1 {
		t.Fatalf("got %d submissions, want one", len(capture.bodies))
	}
	var payload struct {
		Reports []struct {
			Type, Value, Framework string
			Confidence             int
			Tags                   []string
		}
	}
	if err := json.Unmarshal(capture.bodies[0], &payload); err != nil || len(payload.Reports) != 1 {
		t.Fatal("bad report")
	}
	r := payload.Reports[0]
	if r.Value != "1.1.1.1" || r.Type != "ipv4" || r.Framework != "AOF" || r.Confidence != 90 || r.Tags[2] != "aof-go" {
		t.Fatal("incorrect source or attribution")
	}
	if strings.Contains(logs.String(), "1.1.1.1") || bytes.Contains(capture.bodies[0], []byte("private")) || bytes.Contains(capture.bodies[0], []byte("behavior\"")) || bytes.Contains(capture.bodies[0], []byte("eyJ")) {
		t.Fatal("private data in output")
	}

	if strings.Contains(logs.String(), "shadow_") {
		t.Fatal("shadow fields in live events")
	}
	t.Setenv("AOF_MODE", "shadow")
	t.Setenv("AOF_EXCLUDE_CIDRS", "8.8.8.0/24")
	s.policy, err = tracker.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	s.sender, err = s.policy.NewSender(key, "aof-go")
	if err != nil || s.sender != nil {
		t.Fatal("shadow created a sender", err)
	}
	logs.Reset()
	exercise("8.8.8.8", "browser", true)
	if !strings.Contains(logs.String(), `"outcome":"suppressed"`) || strings.Contains(logs.String(), `"qualified":true`) || strings.Contains(logs.String(), "shadow_candidate") {
		t.Fatal("excluded shadow visit")
	}
	for _, keepCookie := range []bool{true, false} {
		logs.Reset()
		exercise("9.9.9.9", "browser", keepCookie)
		for _, field := range []string{"shadow_candidate", "shadow_confirmed", "qualified"} {
			if strings.Count(logs.String(), `"`+field+`":true`) != 1 {
				t.Fatal("incorrect count", field)
			}
		}
		if strings.Count(logs.String(), `"local_only":true`) != 2 || len(capture.bodies) != 1 {
			t.Fatal("shadow reporting")
		}
	}
}
