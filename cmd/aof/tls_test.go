package main

import (
	"bytes"
	"crypto/tls"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDomains(t *testing.T) {
	got, err := parseDomains(" Shop.Example, api.shop.example ,")
	if err != nil || strings.Join(got, " ") != "shop.example api.shop.example" {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"localhost", "192.0.2.1", "https://a.example", "a.example/path", "*.example.com", "a.example;id"} {
		if _, err := parseDomains(bad); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestSelfSignedCertificateSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	hello := &tls.ClientHelloInfo{ServerName: "other.example"}
	serve := func(domains []string) *tls.Certificate {
		config, _, err := certificates(domains, dir)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := config.GetCertificate(hello)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	first, second := serve(nil), serve([]string{"shop.example"})
	if !bytes.Equal(first.Certificate[0], second.Certificate[0]) {
		t.Fatal("certificate changed")
	}
	if _, _, err := certificates(nil, dir+"/missing"); err == nil {
		t.Fatal("expected an error for a missing directory")
	}
}

func TestChallengePathOnly(t *testing.T) {
	var logs bytes.Buffer
	_, challenge, err := certificates([]string{"shop.example"}, "")
	if err != nil {
		t.Fatal(err)
	}
	h := challenge(testServer(&logs))
	for path, code := range map[string]int{"/": 200, "/.well-known/acme-challenge/unknown": 404} {
		r := httptest.NewRequest("GET", "http://shop.example"+path, nil)
		r.RemoteAddr = "192.0.2.1:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatal(path, w.Code)
		}
	}
	if strings.Count(logs.String(), "\n") != 1 {
		t.Fatal("only the decoy page is an event")
	}
}
