package site

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func app(t testing.TB, pin string) *Engine {
	t.Helper()
	a, err := New(strings.Repeat("x", 32), "20", pin, "1")
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func request() Request {
	return Request{Host: "example.test", Peer: "192.0.2.1", Method: "GET", Path: "/", Time: 1800003599, Secure: true}
}
func path(t testing.TB, body, expr string) string {
	t.Helper()
	m := regexp.MustCompile(expr).FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("missing %s", expr)
	}
	return m[1]
}
func cookie(t testing.TB, r Reply) string {
	t.Helper()
	c := r.Headers["Set-Cookie"]
	if !strings.HasSuffix(c, "; HttpOnly; SameSite=Lax; Secure") {
		t.Fatal("insecure cookie")
	}
	return strings.TrimPrefix(strings.Split(c, ";")[0], "visit=")
}

func TestAllEditions(t *testing.T) {
	a := app(t, "0")
	r := request()
	seen := map[int]bool{}
	for range 20 {
		var state State
		home := a.Handle(r, &state)
		id := home.Event.Site
		if seen[id] || home.Status != 200 || !strings.Contains(home.Body, brands[id-1]) {
			t.Fatal(id, "bad home")
		}
		seen[id] = true
		_, seed, epoch := a.variant(r.Host, r.Time)
		cat := catalog(id, seed, epoch)
		if len(cat.Items) != 12 {
			t.Fatal("missing items")
		}
		unique := map[string]bool{}
		for _, item := range cat.Items {
			sub := r
			sub.Path = item.URL
			if !strings.Contains(home.Body, item.URL) || unique[item.URL] {
				t.Fatal(id, "missing or duplicate link", item.URL)
			}
			unique[item.URL] = true
			result := a.Handle(sub, &state)
			if result.Status != 200 || result.Event.Route != "detail" || !strings.Contains(result.Body, item.Image) {
				t.Fatal(id, "bad detail")
			}
			if img := Asset(item.Image, "GET"); img == nil || !strings.HasPrefix(img.Body, "<svg") {
				t.Fatal("asset")
			}
		}
		r.Time += 3600
	}
}
func TestPinRotationAndExpiry(t *testing.T) {
	a := app(t, "0")
	r := request()
	s := new(State)
	first := a.Handle(r, s)
	r.Cookie = cookie(t, first)
	r.Time += 2
	if got := a.Handle(r, s); got.Body != first.Body || got.Event.Site != first.Event.Site {
		t.Fatal("visit changed over rotation")
	}
	fresh := r
	fresh.Cookie = ""
	if a.Handle(fresh, s).Event.Site == first.Event.Site {
		t.Fatal("didn't rotate")
	}
	fresh.Cookie = r.Cookie + "0"
	if a.Handle(fresh, s).Headers["Set-Cookie"] == "" {
		t.Fatal("accepted a tampered cookie")
	}
	r.Time += VisitSeconds
	if a.Handle(r, s).Headers["Set-Cookie"] == "" {
		t.Fatal("accepted expired cookie")
	}
	for _, args := range [][3]string{{"0", "0", "1"}, {"21", "0", "1"}, {"2", "-1", "1"}, {"1", "21", "1"}, {"3", "2", "0"}} {
		if _, err := New(a.Secret, args[0], args[1], args[2]); err == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
}
func TestSavedIsolation(t *testing.T) {
	a := app(t, "1")
	r := request()
	s := new(State)
	home := a.Handle(r, s)
	post := r
	post.Method = "POST"
	action, err := url.Parse(path(t, home.Body, `action="(/saved/[^"]+)"`))
	if err != nil {
		t.Fatal(err)
	}
	post.Path, post.Query = action.Path, action.RawQuery
	post.Cookie = cookie(t, a.Handle(r, s))
	if a.Handle(post, s).Status != 403 {
		t.Fatal("cross-visit save")
	}
	post.Cookie = cookie(t, home)
	saved := a.Handle(post, s)
	if saved.Status != 303 || saved.Headers["Location"] != "/saved" {
		t.Fatal("save")
	}
	r.Cookie = cookie(t, saved)
	r.Path = "/saved"
	if !strings.Contains(a.Handle(r, s).Body, `aria-pressed="true"`) {
		t.Fatal("missing bookmark")
	}
	r.Cookie = ""
	if strings.Contains(a.Handle(r, s).Body, `aria-pressed="true"`) {
		t.Fatal("leaked bookmark")
	}
}
func TestIssuedReferences(t *testing.T) {
	for _, viaJS := range []bool{false, true} {
		a := app(t, "1")
		r := request()
		s := new(State)
		page := a.Handle(r, s)
		if viaJS {
			r.Path = path(t, page.Body, `src="(/assets/[^"]+\.js)"`)
			script := a.Handle(r, s)
			if script.Event.Score != 0 {
				t.Fatal(script.Event)
			}
			r.Path = path(t, script.Body, `"(/feed/[^"]+)"`)
		} else {
			r.Path = path(t, page.Body, `href="(/archive/[^"]+)"`)
		}
		r.Prefetch = true
		if pref := a.Handle(r, s); pref.Event.Score != 0 {
			t.Fatal("prefetch contributed evidence")
		}
		r.Prefetch = false
		r.Method = "HEAD"
		if head := a.Handle(r, s); head.Event.Score != 0 || head.Body != "" {
			t.Fatal("head")
		}
		r.Method = "GET"
		one := a.Handle(r, s)
		if one.Event.Level != "review" || !one.Event.Escalated {
			t.Fatal(one.Event)
		}
		if a.Handle(r, s).Event.Escalated {
			t.Fatal("duplicate escalation")
		}
		r.Path = path(t, one.Body, `"manifest":"([^"]+)"`)
		two := a.Handle(r, s)
		if two.Event.Level != "review" || two.Event.Escalated || two.Status != 200 || !slices.Contains(two.Event.Reasons, "linked_manifest") {
			t.Fatal(two.Event)
		}
		if strings.Contains(two.Body, "score") || strings.Contains(two.Body, "alert") {
			t.Fatal("public telemetry")
		}
		r.Path = "/"
		r.Time += Idle
		if later := a.Handle(r, s); later.Event.Score != 0 || later.Event.Source == one.Event.Source {
			t.Fatal("didn't expire")
		}
		for _, bad := range []string{"/archive/" + strings.Repeat("0", 24) + ".json", "/feed/" + strings.Repeat("a", 24) + ".json", "/assets/" + strings.Repeat("f", 24) + ".js"} {
			r.Path = bad
			if a.Handle(r, s).Status != 404 {
				t.Fatal("served an unissued reference", bad)
			}
		}
	}
}
func TestDetectorBoundaries(t *testing.T) {
	var s State
	o := Observation{Time: 100, Method: "GET", Status: 404}
	for i := 0; i < 12; i++ {
		o.Path = uint64(i)
		e := s.Observe(o, Finding{})
		if (i < 5 && e.Score != 0) || (i == 5 && e.Level != "review") || (i == 11 && e.Level != "review") {
			t.Fatal(i, e)
		}
	}
	o.Time += 60
	if e := s.Observe(o, Finding{}); e.Score != 0 {
		t.Fatal("stale", e)
	}
	o.Path = ^uint64(0)
	o.Query = ^uint64(0) - 2
	for range 200 {
		e := s.Observe(o, Finding{})
		if e.Level != "observe" {
			t.Fatal("identical repeated path", e)
		}
		b, _ := json.Marshal(&s)
		var transport any
		if err := json.Unmarshal(b, &transport); err != nil {
			t.Fatal(err)
		}
		b, _ = json.Marshal(transport)
		if err := json.Unmarshal(b, &s); err != nil {
			t.Fatal(err)
		}
		if s.Recent[len(s.Recent)-1] != o {
			t.Fatal("lost precision in JSON bridge")
		}
	}
	if len(s.Recent) != history {
		t.Fatal("unbounded")
	}
}
func TestNormalNavigation(t *testing.T) {
	a := app(t, "1")
	r := request()
	s := new(State)
	for i := 0; i < 16; i++ {
		r.Query = "q=sample" + strconv.Itoa(i)
		if got := a.Handle(r, s); got.Event.Level != "observe" {
			t.Fatal(got.Event)
		}
	}
	r.Path = "/unknown"
	for i := 0; i < 12; i++ {
		r.Query = "variation=" + strconv.Itoa(i)
		got := a.Handle(r, s)
		if i == 11 && got.Event.Level != "review" {
			t.Fatal(got.Event)
		}
	}
}
func TestRedaction(t *testing.T) {
	a := app(t, "1")
	r := request()
	s := new(State)
	r.Query = "q=" + url.QueryEscape("<b>private</b>")
	r.Cookie = "private"
	r.Host = "private.test"
	got := a.Handle(r, s)
	if strings.Contains(got.Body, "<b>private") || !strings.Contains(got.Body, "&lt;b&gt;private") {
		t.Fatal("search escaping")
	}
	r.Path = "/private"
	r.Method = "PRIVATE"
	bad := a.Handle(r, s)
	b, _ := json.Marshal([]any{got.Event, bad.Event, s})
	for _, sensitive := range []string{"private", r.Peer, a.Secret} {
		if strings.Contains(strings.ToLower(string(b)), sensitive) {
			t.Fatal("leaked input")
		}
	}
}
func BenchmarkRequest(b *testing.B) {
	a := app(b, "1")
	for _, path := range []string{"/", "/missing"} {
		b.Run(fmt.Sprintf("GET%s", path), func(b *testing.B) {
			r := request()
			r.Path = path
			s := new(State)
			b.ReportAllocs()
			for b.Loop() {
				a.Handle(r, s)
			}
		})
	}
}
