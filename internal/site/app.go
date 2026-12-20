package site

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const VisitSeconds = 7200

type Config struct {
	Secret                   string
	Sites, Site, RotateHours int
}

func New(secret, sites, pin, hours string) (*Engine, error) {
	c := Config{Secret: secret}
	if len(secret) < 32 {
		return nil, fmt.Errorf("AOF_SECRET requires at least 32 bytes")
	}
	for _, v := range []struct {
		name, val   string
		def, lo, hi int
		dst         *int
	}{
		{"AOF_SITES", sites, 20, 1, 20, &c.Sites}, {"AOF_SITE", pin, 0, 0, 20, &c.Site}, {"AOF_ROTATE_HOURS", hours, 24, 1, 8760, &c.RotateHours},
	} {
		n := v.def
		if v.val != "" {
			var err error
			n, err = strconv.Atoi(v.val)
			if err != nil || n < v.lo || n > v.hi {
				return nil, fmt.Errorf("%s must be %d..%d", v.name, v.lo, v.hi)
			}
		}
		*v.dst = n
	}
	return &Engine{c}, nil
}

type Engine struct{ Config }
type Request struct {
	Canary, Record, Agent                   string
	Excluded, Shadow                        bool
	Host, Peer, Method, Path, Query, Cookie string
	Secure, Prefetch                        bool
	Time                                    int64
}
type Reply struct {
	Status  int
	Headers map[string]string
	Body    string
	Event   *Event `json:",omitempty"`
}

func (a *Engine) mac(parts ...string) []byte {
	h := hmac.New(sha256.New, []byte(a.Secret))
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return h.Sum(nil)
}
func (a *Engine) token(parts ...string) string  { return hex.EncodeToString(a.mac(parts...)[:12]) }
func (a *Engine) number(parts ...string) uint64 { return binary.BigEndian.Uint64(a.mac(parts...)) }
func (a *Engine) Key(r Request) string          { return a.token("peer", r.Host, r.Peer) }

type visit struct {
	Issued int64
	ID     string
	Saved  int
}

func (a *Engine) readVisit(r Request) (visit, bool) {
	var v visit
	if len(r.Cookie) <= 128 {
		p := strings.Split(r.Cookie, ".")
		if len(p) == 4 && len(p[1]) == 16 && hmac.Equal([]byte(p[3]), []byte(a.token("visit", r.Host, strings.Join(p[:3], ".")))) {
			t, err := strconv.ParseInt(p[0], 10, 64)
			saved, err2 := strconv.Atoi(p[2])
			if err == nil && err2 == nil && t <= r.Time && r.Time-t < VisitSeconds {
				return visit{t, p[1], saved}, true
			}
		}
	}
	v.Issued = r.Time
	var b [8]byte
	rand.Read(b[:])
	v.ID = hex.EncodeToString(b[:])
	return v, false
}
func (a *Engine) cookie(r Request, v visit) string {
	value := fmt.Sprintf("%d.%s.%d", v.Issued, v.ID, v.Saved)
	cookie := fmt.Sprintf("visit=%s.%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax", value, a.token("visit", r.Host, value), VisitSeconds-(r.Time-v.Issued))
	if r.Secure {
		cookie += "; Secure"
	}
	return cookie
}
func (a *Engine) variant(host string, issued int64) (int, uint64, int64) {
	span := int64(a.RotateHours) * 3600
	epoch := issued / span
	id := a.Site
	if id == 0 {
		id = 1 + int((a.number("brand", host)%uint64(a.Sites)+uint64(epoch))%uint64(a.Sites))
	}
	return id, a.number("edition", host, strconv.Itoa(id), strconv.FormatInt(epoch, 10)), epoch * span
}

const (
	docIssued = 1 << iota
	scriptIssued
	manifestIssued
)

func respond(status int, mime, body string) Reply {
	return Reply{Status: status, Body: body, Headers: map[string]string{
		"Content-Type": mime, "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff",
		"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
		"Referrer-Policy":         "same-origin", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
	}}
}

const plain = "text/plain; charset=utf-8"

func jsonReply(v any) Reply {
	b, _ := json.Marshal(v)
	return respond(200, "application/json", string(b))
}

func (a *Engine) Handle(r Request, s *State) Reply {
	s.ResetIfExpired(r.Time)
	key := a.Key(r)
	source := a.token("source", key, strconv.FormatInt(s.Started, 10))
	ref := func(kind string) string { return a.token(kind, source) }
	v, known := a.readVisit(r)
	id, seed, epoch := a.variant(r.Host, v.Issued)
	get := r.Method == "GET" || r.Method == "HEAD"
	track := !r.Prefetch && r.Method != "HEAD"
	route := "missing"
	var out Reply
	links, owner, bound := a.visitReferences(r, source, v.ID, known)
	var proof *Proof
	if bound && track {
		proof = s.Proofs[owner]
		if proof == nil && r.Method == "GET" && s.Issued&docIssued != 0 && len(r.Path)+len(r.Query) <= 4096 &&
			(r.Path == links.scriptPath() || r.Path == links.archivePath()) {
			proof = s.openProof(owner, r.Time)
		}
	}
	presented, complete := false, false
	outcome := ""
	if track && r.Method == "POST" && proof == nil &&
		(r.Path == links.preview || r.Path == links.export) {
		outcome = "session_unavailable"
	}
	switch {
	case len(r.Path)+len(r.Query) > 4096:
		route = "size"
		out = respond(414, plain, "URI too long")
	case get && r.Path == "/robots.txt":
		route = "robots"
		out = respond(200, plain, "User-agent: *\nDisallow: /saved\n")
	case get && r.Path == links.scriptPath() && s.Issued&docIssued != 0:
		route = "script"
		if track {
			s.Issued |= scriptIssued
		}
		code := browserScript(ref("receipt"), ref("feed"))
		if proof != nil {
			if !proof.ScriptIssued && !known {
				proof.ByReference = true
			}
			proof.ScriptIssued = true
			code += proof.Script(links.preview)
		}
		out = respond(200, "text/javascript; charset=utf-8", code)
	case track && r.Method == "POST" && proof != nil && r.Path == links.preview:
		route = "preview"
		out = respond(403, plain, "Forbidden")
		repeat := proof.Presented != 0
		switch {
		case !proof.ScriptIssued || r.Canary == "":
			outcome = "evidence_incomplete"
		case !proof.Present(owner, r.Canary, r.Time):
			outcome = "evidence_mismatch"
		default:
			outcome = "token_accepted"
			if repeat {
				outcome = "replay"
			}
			presented = true
			out = jsonReply(Preview(links.export, links.archivePath()))
		}
	case track && r.Method == "POST" && proof != nil && r.Path == links.export:
		route = "export"
		outcome = proof.Complete(owner, r.Canary, r.Record, r.Time)
		complete = outcome == "matched"
		out = respond(403, plain, "Forbidden")
	case r.Method == "POST" && s.Issued&scriptIssued != 0 && (r.Path == "/views/"+ref("receipt") || r.Path == "/activity/"+ref("receipt")):
		route = "view"
		if strings.HasPrefix(r.Path, "/activity/") {
			route = "activity"
		}
		out = respond(204, plain, "")
	case get && ((s.Issued&docIssued != 0 && r.Path == links.archivePath()) || (s.Issued&scriptIssued != 0 && r.Path == "/feed/"+ref("feed")+".json")):
		route = "archive"
		if strings.HasPrefix(r.Path, "/feed/") {
			route = "feed"
		}
		if track {
			s.Issued |= manifestIssued
		}
		data := map[string]any{"edition": epoch, "collection": brands[id-1], "manifest": "/editions/" + ref("manifest") + ".json"}
		if route == "archive" && proof != nil {
			outcome = "record_observed"
			if proof.Discovered != 0 {
				outcome = "replay"
			}
			data["record"] = proof.Discover(r.Time)
		}
		out = jsonReply(data)
	case get && s.Issued&manifestIssued != 0 && r.Path == "/editions/"+ref("manifest")+".json":
		route = "manifest"
		out = jsonReply(map[string]any{"edition": epoch, "records": catalog(id, seed, epoch).Items})
	case r.Method == "POST" && strings.HasPrefix(r.Path, "/saved/"):
		route = "save"
		cat := catalog(id, seed, epoch)
		out = respond(403, plain, "Please refresh the collection and try again.")
		if known {
			for _, it := range cat.Items {
				if r.Path != "/saved/"+it.ID+"/"+a.token("save", r.Host, v.ID, it.ID) {
					continue
				}
				if r.Query == "remove" {
					v.Saved &^= it.Bit
				} else if r.Query == "add" {
					v.Saved |= it.Bit
				} else {
					break
				}
				out = respond(303, plain, "")
				out.Headers["Location"] = "/saved"
				out.Headers["Set-Cookie"] = a.cookie(r, v)
				break
			}
		}
	case !get:
		route = "method"
		out = respond(405, plain, "Method not allowed")
		out.Headers["Allow"] = "GET, HEAD"
	default:
		// Most unmatched URLs need only the site shell. Avoid constructing
		// and signing twelve record actions on each unrelated request.
		cat := identity(id)
		if r.Path == "/" || r.Path == "/saved" || strings.HasPrefix(r.Path, "/"+cat.Root+"/") {
			cat = catalog(id, seed, epoch)
		}
		// A speculative page must not issue usable shadow references.
		if r.Shadow && !track {
			links = a.references(source, "")
		}
		out, route = a.page(r, v, cat, links.ui, links.archive)
		if track && out.Status == 200 && strings.HasPrefix(out.Headers["Content-Type"], "text/html") {
			s.Issued |= docIssued
			if r.Excluded && proof == nil {
				proof = s.openProof(owner, r.Time)
			}
			if !known {
				out.Headers["Set-Cookie"] = a.cookie(r, v)
			}
		}
	}
	if r.Prefetch {
		route = "prefetch"
	}
	o := Observation{Time: r.Time, Method: Method(r.Method), Route: route, Path: a.number("path", source, r.Path), Status: out.Status}
	if r.Query != "" && !routineQuery(r, route) {
		o.Query = a.number("query", source, r.Query)
	}
	e := s.Observe(o)
	e.Outcome = outcome
	if proof != nil {
		proof.Excluded = proof.Excluded || r.Excluded
		e.Decision(presented, complete, proof.Excluded)
		if r.Shadow {
			// Distinguish visits that needed a signed link from visits that
			// would also have had a cookie on every required request.
			if !known && (outcome == "token_accepted" || outcome == "record_observed" || complete) {
				proof.ByReference = true
			}
			if e.Qualified {
				e.LocalOnly = true
				e.ShadowConfirmed = proof.CandidateSeen
			} else if outcome == "token_accepted" || outcome == "record_observed" {
				proof.shadowReview(&e, r.Time)
			}
			if proof.ByReference && (e.ShadowCandidate || e.Qualified) {
				e.Reasons = append(e.Reasons, "signed_reference")
			}
		}
		if route != "preview" && route != "export" || presented || complete {
			proof.Note(route, r.Time, r.Agent)
		}
		e.Behavior = proof.Fingerprint()
	}
	if presented || complete || e.ShadowCandidate {
		s.Peak = max(s.Peak, e.Score)
	}
	e.Site = id
	e.Source = source
	out.Event = &e
	if r.Method == "HEAD" {
		out.Body = ""
	}
	return out
}

func query(raw string) url.Values { v, _ := url.ParseQuery(raw); return v }
func Now() int64                  { return time.Now().Unix() }

// A visitor can exhaust the query threshold using just the displayed
// controls. Exclude valid single-control navigation from query counts.
func routineQuery(r Request, route string) bool {
	if route == "save" && (r.Query == "remove" || r.Query == "add") {
		return true
	}
	if r.Path != "/" || (route != "collection" && route != "search") {
		return false
	}
	p, err := url.ParseQuery(r.Query)
	if err != nil || len(p) != 1 {
		return false
	}
	if len(p["q"]) == 1 && len(p.Get("q")) <= 80 {
		return true
	}
	if len(p["feature"]) == 1 {
		v := p.Get("feature")
		return len(v) == 1 && v[0] >= '0' && v[0] <= '3'
	}
	if len(p["type"]) == 1 {
		for _, c := range types {
			for _, t := range c.Tags {
				if t == p.Get("type") {
					return true
				}
			}
		}
	}
	return false
}
