package fingerprint

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
)

func grease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func hexList(values []uint16) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if !grease(v) {
			out = append(out, fmt.Sprintf("%04x", v))
		}
	}
	return out
}

func short(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// JA4 is FoxIO's TLS client fingerprint for a hello received over TCP.
func JA4(h *tls.ClientHelloInfo) string {
	var version uint16
	for _, v := range h.SupportedVersions {
		if !grease(v) {
			version = max(version, v)
		}
	}
	name := map[uint16]string{tls.VersionTLS13: "13", tls.VersionTLS12: "12", tls.VersionTLS11: "11", tls.VersionTLS10: "10"}[version]
	if name == "" {
		name = "00"
	}
	sni := "i"
	if h.ServerName != "" {
		sni = "d"
	}
	alpn := "00"
	if len(h.SupportedProtos) > 0 && h.SupportedProtos[0] != "" {
		first := h.SupportedProtos[0]
		alpn = first[:1] + first[len(first)-1:]
	}
	ciphers, extensions := hexList(h.CipherSuites), hexList(h.Extensions)
	head := fmt.Sprintf("t%s%s%02d%02d%s", name, sni, min(len(ciphers), 99), min(len(extensions), 99), alpn)
	slices.Sort(ciphers)
	slices.Sort(extensions)
	extensions = slices.DeleteFunc(extensions, func(e string) bool { return e == "0000" || e == "0010" })
	tail := strings.Join(extensions, ",")
	signatures := make([]uint16, 0, len(h.SignatureSchemes))
	for _, s := range h.SignatureSchemes {
		signatures = append(signatures, uint16(s))
	}
	if list := hexList(signatures); len(list) > 0 && tail != "" {
		tail += "_" + strings.Join(list, ",")
	}
	return head + "_" + short(strings.Join(ciphers, ",")) + "_" + short(tail)
}

// Conn remembers the client's hello, which net/http does not expose.
type Conn struct {
	net.Conn
	ja4 atomic.Pointer[string]
}

type listener struct{ net.Listener }

func (l listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &Conn{Conn: c}, nil
}

// Listen returns a TLS listener whose connections carry their JA4.
func Listen(inner net.Listener, config *tls.Config) net.Listener {
	config = config.Clone()
	next := config.GetConfigForClient
	config.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if c, ok := h.Conn.(*Conn); ok {
			value := JA4(h)
			c.ja4.Store(&value)
		}
		if next != nil {
			return next(h)
		}
		return nil, nil
	}
	return tls.NewListener(listener{inner}, config)
}

type connKey struct{}

// ConnContext is for http.Server.ConnContext.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if t, ok := c.(*tls.Conn); ok {
		if inner, ok := t.NetConn().(*Conn); ok {
			return context.WithValue(ctx, connKey{}, inner)
		}
	}
	return ctx
}

func clientJA4(ctx context.Context) string {
	if c, ok := ctx.Value(connKey{}).(*Conn); ok {
		if value := c.ja4.Load(); value != nil {
			return *value
		}
	}
	return ""
}
