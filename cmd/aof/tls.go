package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

var validDomain = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

func parseDomains(raw string) ([]string, error) {
	var out []string
	for _, d := range strings.Split(raw, ",") {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if len(d) > 253 || !validDomain.MatchString(d) {
			return nil, errors.New("AOF_DOMAINS must be a comma-separated list of hostnames")
		}
		out = append(out, d)
	}
	return out, nil
}

// certificates serves Let's Encrypt certificates for the named domains. Every
// other connection, and any domain whose certificate isn't ready, gets a
// self-signed one, so the sensor never misses a client over a certificate.
func certificates(domains []string, dir string) (*tls.Config, func(http.Handler) http.Handler, error) {
	fallback, err := selfSigned(dir)
	if err != nil {
		return nil, nil, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	config.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return fallback, nil }
	plain := func(h http.Handler) http.Handler { return h }
	if len(domains) == 0 {
		return config, plain, nil
	}
	manager := &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(domains...)}
	if dir != "" {
		manager.Cache = autocert.DirCache(filepath.Join(dir, "certificates"))
	}
	named := make(map[string]bool, len(domains))
	for _, d := range domains {
		named[d] = true
	}
	config.NextProtos = append(config.NextProtos, "acme-tls/1")
	config.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !named[strings.TrimSuffix(strings.ToLower(h.ServerName), ".")] {
			return fallback, nil
		}
		cert, err := manager.GetCertificate(h)
		if err != nil {
			log.Printf("certificate for %s not ready, using a self-signed one", h.ServerName)
			return fallback, nil
		}
		return cert, nil
	}
	return config, func(h http.Handler) http.Handler { return manager.HTTPHandler(h) }, nil
}

// selfSigned keeps one certificate across restarts when there is a directory
// for it. A certificate that changes on every restart would stand out.
func selfSigned(dir string) (*tls.Certificate, error) {
	path := filepath.Join(dir, "self-signed.pem")
	if dir != "" {
		if data, err := os.ReadFile(path); err == nil {
			if cert, err := tls.X509KeyPair(data, data); err == nil && time.Now().Before(cert.Leaf.NotAfter) {
				return &cert, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	data := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})...)
	if dir != "" {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return nil, errors.New("AOF_STATE_DIR is not writable")
		}
	}
	cert, err := tls.X509KeyPair(data, data)
	return &cert, err
}
