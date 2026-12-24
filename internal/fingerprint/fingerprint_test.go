package fingerprint

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
)

const key = "aof_ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

// api is a stand-in for the fingerprint service.
type api struct {
	sync.Mutex
	*httptest.Server
	events map[string][]Event
	raw    bytes.Buffer
	posts  int
	stop   bool
}

func newAPI(t *testing.T) *api {
	a := &api{events: map[string][]Event{}}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+key {
			t.Error("missing key")
		}
		body, _ := io.ReadAll(r.Body)
		dec, _ := zstd.NewReader(nil)
		defer dec.Close()
		text, err := dec.DecodeAll(body, nil)
		if err != nil {
			t.Error(err)
		}
		a.Lock()
		defer a.Unlock()
		a.posts++
		a.raw.WriteString(r.URL.Path + "\n")
		a.raw.Write(text)
		id := strings.Split(r.URL.Path, "/")[1]
		for lines := bufio.NewScanner(bytes.NewReader(text)); lines.Scan(); {
			var ev Event
			if err := json.Unmarshal(lines.Bytes(), &ev); err != nil {
				t.Error(err)
			}
			a.events[id] = append(a.events[id], ev)
		}
		json.NewEncoder(w).Encode(map[string]bool{"stop": a.stop})
	}))
	t.Cleanup(a.Close)
	t.Setenv("AOF_FINGERPRINT_URL", a.URL)
	return a
}

func TestJA4MatchesPublishedExample(t *testing.T) {
	hello := &tls.ClientHelloInfo{
		ServerName: "example.com", SupportedProtos: []string{"h2", "http/1.1"}, SupportedVersions: []uint16{0x2a2a, 0x0304, 0x0303},
		CipherSuites:     []uint16{0x3a3a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions:       []uint16{0x1a1a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015},
		SignatureSchemes: []tls.SignatureScheme{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
	}
	if got := JA4(hello); got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatal(got)
	}
	if got := JA4(&tls.ClientHelloInfo{}); got != "t00i000000_000000000000_000000000000" {
		t.Fatal(got)
	}
}

func TestSendsClientTraitsOnly(t *testing.T) {
	a := newAPI(t)
	s, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("198.51.100.7")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.Observe("shop.example", ip, r) })
	srv := &http.Server{Handler: handler, ConnContext: ConnContext, TLSConfig: &tls.Config{NextProtos: []string{"h2", "http/1.1"}}}
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	defer cert.Close()
	srv.TLSConfig.Certificates = cert.TLS.Certificates
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(Listen(inner, srv.TLSConfig))
	defer srv.Close()
	for _, h2 := range []bool{false, true} {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: h2}}
		req, _ := http.NewRequest("POST", "https://"+inner.Addr().String()+"/login?token=private-query", strings.NewReader("private-body"))
		req.Header.Set("User-Agent", "agent/1.0")
		req.Header.Set("Cookie", "private-cookie")
		req.Header.Set("Authorization", "private-credential")
		req.Header.Set("X-Custom", "private-value")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if (res.ProtoMajor == 2) != h2 {
			t.Fatal(res.Proto)
		}
	}
	s.Stop()
	if text := a.raw.String(); strings.Contains(text, "private") || strings.Contains(text, "198.51.100") {
		t.Fatal(text)
	}
	if len(a.events) != 1 {
		t.Fatal("expected one session")
	}
	for id, events := range a.events {
		source, _, _ := strings.Cut(id, ".")
		if !regexp.MustCompile(`^[a-f0-9]{32}\.[0-9]+$`).MatchString(id) || source != s.SourceID(ip) {
			t.Fatal(id)
		}
		if len(events) != 2 {
			t.Fatal(len(events))
		}
		for _, ev := range events {
			if !regexp.MustCompile(`^t13i[0-9]{4}(h2|00)_[a-f0-9]{12}_[a-f0-9]{12}$`).MatchString(ev.JA4) {
				t.Fatal(ev.JA4)
			}
			if ev.Path != "/login" || ev.Target != "shop.example" || ev.Method != "POST" || ev.Headers["user-agent"][0] != "agent/1.0" {
				t.Fatal(ev)
			}
			if v, ok := ev.Headers["authorization"]; !ok || len(v) != 0 {
				t.Fatal("header names are kept without values")
			}
		}
	}
}

func TestStopsWhenAnswered(t *testing.T) {
	a := newAPI(t)
	a.stop = true
	s, _ := New(key)
	r := httptest.NewRequest("GET", "http://shop.example/", nil)
	for range 5 * batchSize {
		s.Observe("shop.example", netip.MustParseAddr("198.51.100.7"), r)
	}
	s.Stop()
	// A session boundary during the test allows one more.
	if a.posts > 2 {
		t.Fatal(a.posts)
	}
}

func TestSourceIsPrivateToTheKey(t *testing.T) {
	newAPI(t)
	one, _ := New(key)
	two, _ := New("aof_" + strings.Repeat("e", 64))
	defer one.Stop()
	defer two.Stop()
	ip := netip.MustParseAddr("198.51.100.7")
	if one.SourceID(ip) == two.SourceID(ip) || one.SourceID(ip) != one.SourceID(netip.MustParseAddr("::ffff:198.51.100.7")) {
		t.Fatal("source ID")
	}
}

func TestDisabledAndLateRequests(t *testing.T) {
	newAPI(t)
	r := httptest.NewRequest("GET", "http://shop.example/", nil)
	ip := netip.MustParseAddr("198.51.100.7")
	for _, off := range []string{"false", "0", "off", "No"} {
		t.Setenv("AOF_FINGERPRINT_ENABLED", off)
		if s, err := New(key); s != nil || err != nil {
			t.Fatal(off)
		}
	}
	t.Setenv("AOF_FINGERPRINT_ENABLED", "")
	s, _ := New("")
	s.Observe("shop.example", ip, r)
	if s.SourceID(ip) != "" {
		t.Fatal("a disabled sender has no source ID")
	}
	s.Stop()
	s, _ = New(key)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 500 {
				s.Observe("shop.example", ip, r)
			}
		})
	}
	s.Stop()
	wg.Wait()
	s.Observe("shop.example", ip, r)
}
