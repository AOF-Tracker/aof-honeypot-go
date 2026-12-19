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
	sender, err := tracker.New(key, "aof-go")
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
	if r.Value != "1.1.1.1" || r.Type != "ipv4" || r.Framework != "AOF" || r.Confidence < 60 || r.Tags[2] != "aof-go" {
		t.Fatal("incorrect source or attribution")
	}
	if strings.Contains(logs.String(), "1.1.1.1") || bytes.Contains(capture.bodies[0], []byte("private")) {
		t.Fatal("private data in output")
	}
}
