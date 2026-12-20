package site

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// Carry only serialized state between requests, as on the edge.
func TestShadowEvidence(t *testing.T) {
	for _, tc := range []struct {
		name                                string
		live, recordFirst, held, cookieless bool
		gap                                 int64
	}{
		{name: "token first"}, {name: "record first", recordFirst: true},
		{name: "last valid second", gap: 59}, {name: "expired", gap: 60, recordFirst: true},
		{name: "excluded early", held: true}, {name: "excluded record", held: true, recordFirst: true},
		{name: "live", live: true},
		{name: "no cookies", cookieless: true}, {name: "no cookies reverse", cookieless: true, recordFirst: true},
		{name: "no cookies excluded", cookieless: true, held: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := app(t, "1")
			r := request()
			r.Shadow = !tc.live
			var s State
			call := func(method, url string) Reply {
				t.Helper()
				r.Method, r.Path = method, url
				res := a.Handle(r, &s)
				b, err := json.Marshal(&s)
				s = State{}
				if err != nil || json.Unmarshal(b, &s) != nil {
					t.Fatal("state round trip")
				}
				if res.Event == nil || strings.Contains(res.Body, "shadow_candidate") || strings.Contains(res.Body, "joined_evidence") {
					t.Fatal("invalid response")
				}
				return res
			}
			home := call("GET", "/")
			other := cookie(t, call("GET", "/"))
			r.Cookie = cookie(t, home)
			if tc.cookieless {
				r.Cookie = ""
			}
			visit := r.Cookie
			archive := path(t, home.Body, `href="(/archive/[^"]+)"`)
			script := call("GET", path(t, home.Body, `src="(/assets/[^"]+\.js)"`))
			if !strings.Contains(script.Body, `credentials:"same-origin"`) {
				t.Fatal("preview would discard visit")
			}
			token := path(t, script.Body, `const t="([^"]+)"`)
			preview := path(t, script.Body, `fetch\("(/preview/[^"]+)"`)
			weak := func(e *Event) {
				t.Helper()
				if e.Qualified || e.ShadowCandidate || e.ShadowConfirmed {
					t.Fatal("weak evidence joined", e.Outcome)
				}
			}
			r.Cookie = ""
			e := call("POST", preview).Event
			weak(e)
			// Only shadow can recover the visit from the signed preview URL.
			wantOutcome := "evidence_incomplete"
			if tc.live {
				wantOutcome = "session_unavailable"
			}
			if e.Outcome != wantOutcome {
				t.Fatal(e.Outcome)
			}
			r.Cookie = other
			weak(call("GET", archive).Event)
			r.Cookie = visit
			r.Prefetch = true
			weak(call("GET", archive).Event)
			r.Prefetch = false
			weak(call("HEAD", archive).Event)
			r.Canary = "unissued"
			e = call("POST", preview).Event
			weak(e)
			if e.Outcome != "evidence_mismatch" {
				t.Fatal(e.Outcome)
			}
			r.Canary = token
			var final string
			read := func() *Event {
				res := call("GET", archive)
				r.Record = path(t, res.Body, `"record":"([^"]+)"`)
				return res.Event
			}
			use := func() *Event {
				res := call("POST", preview)
				if path(t, res.Body, `"archive":"([^"]+)"`) != archive || strings.Contains(res.Body, `"record":`) || strings.Contains(res.Body, token) {
					t.Fatal("preview must point to a separate record without disclosing either value")
				}
				final = path(t, res.Body, `"export":"([^"]+)"`)
				return res.Event
			}
			first, second := use, read
			if tc.recordFirst {
				first, second = read, use
			}
			r.Excluded = tc.held
			weak(first())
			r.Excluded = false
			weak(first())
			r.Time += tc.gap
			e = second()
			want := !tc.live && !tc.held && tc.gap < 60
			if e.ShadowCandidate != want || e.Qualified || e.ShadowConfirmed {
				t.Fatal("bad candidate", e.Outcome)
			}
			if want && (!e.LocalOnly || e.Score != 75 || e.Level != "review" || e.Outcome != "joined_evidence") {
				t.Fatal("review semantics")
			}
			if tc.held && e.Outcome != "suppressed" || tc.gap >= 60 && e.Outcome != "evidence_expired" {
				t.Fatal(e.Outcome)
			}
			weak(second())
			res := call("POST", final)
			e = res.Event
			qualifies := !tc.held && tc.gap < 60
			if res.Status != 403 || e.Qualified != qualifies || e.ShadowConfirmed != want || e.ShadowCandidate || e.LocalOnly != want {
				t.Fatal("unexpected final decision", e.Outcome)
			}
			if slices.Contains(e.Reasons, "signed_reference") != (qualifies && tc.cookieless) {
				t.Fatal("wrong visit binding")
			}
			if qualifies && (e.Score != 90 || e.Level != "alert" || !e.Escalated) {
				t.Fatal("alert changed")
			}
			repeat := call("POST", final)
			weak(repeat.Event)
			if repeat.Event.Outcome != "replay" || res.Body != repeat.Body {
				t.Fatal("repeat decision")
			}
		})
	}
}

// Two cookie-free visits behind one address may interleave. Neither source
// history nor a copied cookie is enough to join their evidence.
func TestShadowReferenceIsolation(t *testing.T) {
	a, r := app(t, "1"), request()
	r.Shadow = true
	var s State
	call := func(method, path string) Reply {
		t.Helper()
		r.Method, r.Path = method, path
		return a.Handle(r, &s)
	}
	weak := func(out Reply) {
		t.Helper()
		if e := out.Event; e.Qualified || e.ShadowCandidate || e.ShadowConfirmed || e.Level == "alert" {
			t.Fatal("unexpected decision", e.Outcome)
		}
	}
	first, second := call("GET", "/"), call("GET", "/")
	ui := func(page Reply) string { return path(t, page.Body, `src="(/assets/[^"]+\.js)"`) }
	archive := func(page Reply) string { return path(t, page.Body, `href="(/archive/[^"]+)"`) }
	if ui(first) == ui(second) || archive(first) == archive(second) {
		t.Fatal("visits shared references")
	}
	for _, bad := range []string{ui(first) + "x", strings.Replace(ui(first), "/assets/", "/archive/", 1), archive(first) + "x"} {
		weak(call("GET", bad))
	}
	r.Prefetch = true
	speculative := call("GET", "/")
	weak(call("GET", archive(first)))
	r.Prefetch = false
	weak(call("HEAD", ui(first)))
	weak(call("GET", ui(speculative)))
	weak(call("GET", archive(speculative)))
	if len(s.Proofs) != 0 {
		t.Fatal("unissued or speculative reference created a proof")
	}
	script := call("GET", ui(first))
	preview := path(t, script.Body, `fetch\("(/preview/[^"]+)"`)
	token := path(t, script.Body, `const t="([^"]+)"`)
	r.Canary = token
	response := call("POST", preview)
	weak(response)
	export := path(t, response.Body, `"export":"([^"]+)"`)
	other := call("GET", archive(second))
	weak(other)
	r.Record = path(t, other.Body, `"record":"([^"]+)"`)
	weak(call("POST", export))
	weak(call("POST", path(t, call("GET", ui(second)).Body, `fetch\("(/preview/[^"]+)"`)))
	for _, invalid := range []string{cookie(t, second), cookie(t, first) + "x"} {
		r.Cookie = invalid
		weak(call("GET", archive(first)))
	}
	r.Cookie = ""
	record := call("GET", archive(first))
	if !record.Event.ShadowCandidate {
		t.Fatal("first visit was merged with other traffic")
	}
	weak(call("POST", export))
	r.Record = path(t, record.Body, `"record":"([^"]+)"`)
	for _, bad := range []Request{
		{Peer: "192.0.2.2", Host: r.Host}, {Peer: r.Peer, Host: "other.test"},
		{Peer: r.Peer, Host: r.Host, Cookie: cookie(t, second)},
		{Peer: r.Peer, Host: r.Host, Cookie: "invalid"},
	} {
		old := r
		r.Peer, r.Host, r.Cookie = bad.Peer, bad.Host, bad.Cookie
		weak(call("POST", export))
		r = old
	}
	r.Prefetch = true
	weak(call("POST", export))
	r.Prefetch = false
	r.Cookie = cookie(t, first)
	r.Shadow = false
	weak(call("POST", export))
	r.Shadow = true
	final := call("POST", export)
	if final.Status != 403 || !final.Event.Qualified || !final.Event.LocalOnly || !final.Event.ShadowConfirmed {
		t.Fatal("failed to resume signed visit")
	}
	r.Cookie = ""
	weak(call("POST", export))
	raw, _ := json.Marshal(final.Event)
	for _, private := range []string{token, r.Record, cookie(t, first), preview, export, ui(first), archive(first)} {
		if strings.Contains(string(raw), private) {
			t.Fatal("event leaked visit data")
		}
	}
	r.Time += Window
	weak(call("GET", "/"))
	weak(call("GET", ui(first)))
	weak(call("GET", archive(first)))
	weak(call("POST", export))
	if len(s.Proofs) != 0 {
		t.Fatal("expired reference issued fresh evidence")
	}
}

func TestShadowPassiveTraffic(t *testing.T) {
	a, r := app(t, "1"), request()
	r.Shadow = true
	var s State
	get := func(url string) Reply {
		t.Helper()
		r.Path = url
		out := a.Handle(r, &s)
		if e := out.Event; e.Score > 55 || e.ShadowCandidate || e.Qualified || e.Level == "alert" {
			t.Fatal("passive traffic qualified", e.Route, e.Score)
		}
		return out
	}
	for range 20 {
		r.Time++
		page := get("/")
		script := get(path(t, page.Body, `src="(/assets/[^"]+\.js)"`))
		archive := get(path(t, page.Body, `href="(/archive/[^"]+)"`))
		get(path(t, script.Body, `"(/feed/[^"]+)"`))
		get(path(t, archive.Body, `"manifest":"([^"]+)"`))
		get(path(t, script.Body, `fetch\("(/preview/[^"]+)"`))
		if len(s.Proofs) > 8 || len(s.Recent) > history {
			t.Fatal("unbounded visit history")
		}
	}
	if s.Peak != 55 {
		t.Fatal("passive review not exercised")
	}
}
