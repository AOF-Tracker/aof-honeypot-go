package main

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/AOF-Tracker/aof-honeypot-go/internal/site"
	"github.com/AOF-Tracker/aof-honeypot-go/internal/tracker"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const capacity = 8192

type entry struct {
	sync.Mutex
	key   string
	state site.State
	last  int64 // protected by cache mutex
}
type server struct {
	policy tracker.Policy
	sender *tracker.Sender
	app    *site.Engine
	log    *json.Encoder
	logMu  sync.Mutex
	proxy  netip.Addr
	mu     sync.Mutex
	queue  list.List
	peers  map[string]*list.Element
}

func (s *server) acquire(key string, t int64) *entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if el := s.peers[key]; el != nil {
		s.queue.MoveToFront(el)
		p := el.Value.(*entry)
		p.last = t
		return p
	}
	if len(s.peers) >= capacity {
		s.discard()
	}
	p := &entry{key: key, last: t}
	s.peers[key] = s.queue.PushFront(p)
	return p
}
func (s *server) discard() {
	delete(s.peers, s.queue.Remove(s.queue.Back()).(*entry).key)
}
func (s *server) expire(t int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tail := s.queue.Back(); tail != nil && t-tail.Value.(*entry).last >= site.Idle; tail = s.queue.Back() {
		s.discard()
	}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if asset := site.Asset(r.URL.Path, r.Method); asset != nil {
		write(w, *asset)
		return
	}
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		http.Error(w, "Invalid address", 400)
		return
	}
	ip = ip.Unmap()
	secure := r.TLS != nil
	if s.proxy.IsValid() && ip == s.proxy {
		ip, err = netip.ParseAddr(r.Header.Get("X-Real-IP"))
		if err != nil {
			http.Error(w, "Invalid address", 400)
			return
		}
		secure = r.Header.Get("X-Forwarded-Proto") == "https"
	}
	cookie := ""
	if c, err := r.Cookie("visit"); err == nil {
		cookie = c.Value
	}
	req := site.Request{Headers: submitted(r.Header), Body: body(w, r),
		Shadow: s.policy.Shadow, Excluded: site.Crawler(ip) || s.policy.Suppressed(ip), Host: strings.ToLower(r.Host), Peer: ip.Unmap().String(), Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery,
		Cookie: cookie, Secure: secure, Prefetch: strings.Contains(strings.ToLower(r.Header.Get("Sec-Purpose")+" "+r.Header.Get("Purpose")), "prefetch")}
	p := s.acquire(s.app.Key(req), site.Now())
	var out site.Reply
	func() {
		p.Lock()
		defer p.Unlock()
		req.Time = site.Now()
		out = s.app.Handle(req, &p.state)
	}()
	if out.Event != nil {
		out.Event.LocalOnly = out.Event.LocalOnly || (out.Event.Qualified && s.sender == nil)
		s.sender.Observe(ip, *out.Event)
	}
	s.logMu.Lock()
	err = s.log.Encode(out.Event)
	s.logMu.Unlock()
	if err != nil {
		log.Print("event write failed")
	}
	write(w, out)
}

// submitted joins the header values a client chose. The referring page and the
// visit cookie repeat automatically, so neither can count as a deliberate use.
func submitted(h http.Header) string {
	var b strings.Builder
	for name, values := range h {
		if name == "Referer" {
			continue
		}
		for _, v := range values {
			if b.Len()+len(v) < site.MaxText {
				b.WriteString(v)
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

// body reads a bounded prefix. A slow or oversized upload is never buffered.
func body(w http.ResponseWriter, r *http.Request) string {
	if r.Body == nil || r.ContentLength == 0 {
		return ""
	}
	data, _ := io.ReadAll(io.LimitReader(r.Body, site.MaxText))
	if r.ContentLength < 0 || r.ContentLength > site.MaxText {
		w.Header().Set("Connection", "close")
	}
	return string(data)
}

func write(w http.ResponseWriter, r site.Reply) {
	for k, v := range r.Headers {
		w.Header().Set(k, v)
	}
	w.WriteHeader(r.Status)
	if r.Body != "" {
		io.WriteString(w, r.Body)
	}
}

func main() {
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "report" {
			log.Fatal("usage: aof [report]")
		}
		if err := report(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	addr := os.Getenv("AOF_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	secret := os.Getenv("AOF_SECRET")
	if secret == "" {
		var b [32]byte
		rand.Read(b[:])
		secret = hex.EncodeToString(b[:])
		log.Print("using an ephemeral key, visits reset on restart")
	}
	app, err := site.New(secret, os.Getenv("AOF_SITES"), os.Getenv("AOF_SITE"), os.Getenv("AOF_ROTATE_HOURS"))
	if err != nil {
		log.Fatal(err)
	}
	s := &server{app: app, peers: make(map[string]*list.Element), log: json.NewEncoder(os.Stdout)}
	s.policy, err = tracker.LoadPolicy()
	if err != nil {
		log.Fatal(err)
	}
	s.sender, err = s.policy.NewSender(os.Getenv("AOF_API_KEY"), "aof-go")
	if err != nil {
		log.Fatal(err)
	}
	defer s.sender.Stop()
	if a := os.Getenv("AOF_PROXY_IP"); a != "" {
		s.proxy, err = netip.ParseAddr(a)
		if err != nil {
			log.Fatal("invalid AOF_PROXY_IP")
		}
		s.proxy = s.proxy.Unmap()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := http.Server{Addr: addr, Handler: s, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on http://%s, AOF reporting enabled=%t, shadow=%t", listener.Addr(), s.sender != nil, s.policy.Shadow)
	go func() {
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			timeout, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := srv.Shutdown(timeout); err != nil {
				log.Print(err)
			}
			return
		case <-ticker.C:
			s.expire(site.Now())
		}
	}
}
