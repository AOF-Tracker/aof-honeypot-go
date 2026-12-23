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
	"slices"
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
	Host, Peer, Method, Path, Query, Cookie string
	// Submitted text, for matching only. It is never logged or stored.
	Headers, Body                      string
	Excluded, Shadow, Secure, Prefetch bool
	Time                               int64
}

// Longest prefix of the headers and of the body that is examined.
const MaxText = 4096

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
	s.Expire(r.Time)
	r.Headers, r.Body = clip(r.Headers), clip(r.Body)
	d := a.decoys(r)
	source := a.token("source", d.key, strconv.FormatInt(s.Started, 10))
	v, known := a.readVisit(r)
	id, seed, epoch := a.variant(r.Host, v.Issued)
	fits := len(r.Path)+len(r.Query) <= 4096
	f := Finding{Held: r.Excluded}
	// A browser can prefetch on its own. Speculative requests prove nothing.
	if !r.Prefetch && fits {
		d.inspect(r, &f)
		if f.Techniques = Techniques(r.Path+"\n"+r.Query+"\n"+r.Body, r.Headers); len(f.Techniques) > 0 {
			f.Add(AttackPayload)
		}
		s.Sweep(r.Path, r.Time, &f)
	}
	var out Reply
	route := "size"
	if fits {
		out, route = a.route(r, s, d, &f, v, known, id, seed, epoch)
	} else {
		out = respond(414, plain, "URI too long")
	}
	// The preview and export expect the token, and public pages ignore it.
	// Anywhere else, the client is trying to spend it.
	if f.Has(TokenUsed) && !slices.Contains(tokenRoutes, route) {
		f.Add(TokenRedirected)
	}
	if r.Prefetch {
		route = "prefetch"
		f = Finding{Held: r.Excluded}
	}
	o := Observation{Time: r.Time, Method: Method(r.Method), Route: route, Path: a.number("path", source, r.Path), Status: out.Status}
	if r.Query != "" && !routineQuery(r, route) {
		o.Query = a.number("query", source, r.Query)
	}
	e := s.Observe(o, f)
	e.LocalOnly = r.Shadow && e.Qualified
	e.Site = id
	e.Source = source
	out.Event = &e
	if r.Method == "HEAD" {
		out.Body = ""
	}
	return out
}

func clip(s string) string { return s[:min(len(s), MaxText)] }

var tokenRoutes = []string{"preview", "export", "collection", "search", "detail", "about", "saved", "save", "robots", "sitemap", "script", "archive", "feed", "manifest", "view", "activity"}

func (a *Engine) route(r Request, s *State, d decoys, f *Finding, v visit, known bool, id int, seed uint64, epoch int64) (Reply, string) {
	get := r.Method == "GET" || r.Method == "HEAD"
	brand := brands[id-1]
	items := func() []Item { return catalog(id, seed, epoch).Items }
	redirect := func(to string) Reply {
		out := respond(303, plain, "")
		out.Headers["Location"] = to
		return out
	}
	wrongMethod := func(allow string) Reply {
		out := respond(405, plain, "Method not allowed")
		out.Headers["Allow"] = allow
		return out
	}
	page := func(status int, name, notice string) (Reply, string) {
		cat := identity(id)
		if r.Path == "/" || r.Path == "/saved" || strings.HasPrefix(r.Path, "/"+cat.Root+"/") {
			cat = catalog(id, seed, epoch)
		}
		out, route := a.page(r, v, cat, d, name, notice)
		if status != 0 {
			out.Status = status
		}
		if !r.Prefetch && r.Method != "HEAD" && !known && out.Status == 200 {
			out.Headers["Set-Cookie"] = a.cookie(r, v)
		}
		return out, route
	}
	switch {
	case get && r.Path == "/robots.txt":
		return respond(200, plain, d.robots()), "robots"
	case get && r.Path == "/sitemap.xml":
		return sitemap(r, catalog(id, seed, epoch)), "sitemap"
	case get && d.at(r.Path, d.script, "script"):
		return respond(200, "text/javascript; charset=utf-8", browserScript(d.receipt, d.feed)+d.tokenCode(r.Time)), "script"
	case d.at(r.Path, d.preview, "preview"):
		if get {
			return wrongMethod("POST"), "preview"
		}
		if !f.Has(TokenUsed) || f.Has(TokenForged) {
			return respond(403, plain, "Forbidden"), "preview"
		}
		if f.Outcome == "" {
			f.Outcome = "token_accepted"
		}
		return jsonReply(d.previewed()), "preview"
	case d.at(r.Path, d.export, "export"):
		// Its address is revealed only to a client that used the token.
		if mutates(r.Method) || f.Has(TokenUsed, RecordUsed) {
			f.Add(Restricted)
		}
		if get {
			return wrongMethod("POST"), "export"
		}
		return respond(403, plain, "Forbidden"), "export"
	case r.Method == "POST" && (r.Path == "/views/"+d.receipt || r.Path == "/activity/"+d.receipt):
		if strings.HasPrefix(r.Path, "/activity/") {
			return respond(204, plain, ""), "activity"
		}
		return respond(204, plain, ""), "view"
	case get && d.at(r.Path, d.archive, "archive"):
		return jsonReply(map[string]any{"edition": epoch, "collection": brand, "manifest": d.manifest, "record": d.record}), "archive"
	case get && d.at(r.Path, d.feed, "feed"):
		return jsonReply(map[string]any{"edition": epoch, "collection": brand, "manifest": d.manifest}), "feed"
	case get && d.at(r.Path, d.manifest, "manifest"):
		return jsonReply(map[string]any{"edition": epoch, "records": items()}), "manifest"
	case get && anyOf(configPaths, r.Path):
		return respond(200, plain, d.config(brand)), "config"
	case get && anyOf(schemaPaths, r.Path):
		return d.schema(brand), "schema"
	case get && anyOf(staffPaths, r.Path):
		return redirect("/login"), "staff"
	case r.Path == "/login" && get:
		return page(0, "login", "")
	case r.Path == "/login" && r.Method == "POST":
		if f.Has(CredentialUsed) {
			return page(403, "login", "This account can only sign in from the studio.")
		}
		if submitted(r.Body) && !r.Prefetch {
			s.Guess(r.Time, f)
		}
		return page(401, "login", "The name or password is incorrect.")
	case under(r.Path, "/api"):
		return d.api(r, f, items)
	case r.Method == "POST" && strings.HasPrefix(r.Path, "/saved/"):
		return a.save(r, v, known, items()), "save"
	case !get:
		return wrongMethod("GET, HEAD"), "method"
	}
	return page(0, "", "")
}

func (a *Engine) save(r Request, v visit, known bool, items []Item) Reply {
	if known {
		for _, it := range items {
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
			out := respond(303, plain, "")
			out.Headers["Location"] = "/saved"
			out.Headers["Set-Cookie"] = a.cookie(r, v)
			return out
		}
	}
	return respond(403, plain, "Please refresh the collection and try again.")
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
