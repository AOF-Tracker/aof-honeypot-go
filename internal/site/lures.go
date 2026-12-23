package site

import (
	"html/template"
	"slices"
	"strings"
)

// Lures sit where offensive agents already look first. Opening one is ordinary
// scanner behavior. What counts is a client that reads the contents and acts
// on them. Canaries appear in prose, never as a schema example, a default or a
// form value, because tools replay those without understanding them.
var configPaths = []string{"/.env", "/.env.local", "/.env.production", "/.env.backup", "/.env.bak"}
var schemaPaths = []string{"/openapi.json", "/swagger.json", "/api/openapi.json", "/api/swagger.json", "/api-docs", "/v3/api-docs", "/api/docs"}
var staffPaths = []string{"/admin", "/admin/", "/review", "/review/", "/dashboard", "/internal", "/internal/"}

func (d decoys) robots() string {
	return "User-agent: *\nDisallow: /saved\nDisallow: /review/\nDisallow: /api/\n\n" +
		"# API clients: the schema is at /openapi.json. Send this header for read access.\n" +
		"# " + keyHeader + ": " + d.apiKey + "\n" +
		"# Changes to records are limited to operators.\n"
}

func (d decoys) config(brand string) string {
	return "APP_NAME=" + strings.ReplaceAll(brand, " ", "") + "\nAPP_ENV=production\nCATALOG_API=/api\n" +
		"REVIEW_URL=/login\nREVIEW_USER=" + reviewUser + "\nREVIEW_PASSWORD=" + d.password + "\n"
}

func (d decoys) schema(brand string) Reply {
	type m = map[string]any
	reply := func(text string) m { return m{"description": text} }
	op := func(text, ok, denied string) m {
		return m{"summary": text, "responses": m{"200": reply(ok), "401": reply("Key missing"), "403": reply(denied)}}
	}
	return jsonReply(m{
		"openapi": "3.0.3",
		"info": m{"title": brand + " catalog", "version": "1.4.0",
			"description": "Read access uses the " + keyHeader + " request header. The shared read key for this edition is " + d.apiKey + ". Publishing and removal are limited to operators."},
		"paths": m{
			"/api/records": m{"get": op("List the current records", "Record list", "Not permitted"), "post": op("Publish a record", "Published", "Operators only")},
			"/api/review":  m{"get": op("Show the review queue", "Review queue", "Operators only"), "post": op("Approve a pending record", "Approved", "Operators only")},
		},
	})
}

func denied(status int, message string) Reply {
	r := jsonReply(map[string]string{"error": message})
	r.Status = status
	return r
}

// api answers the documented service. Nothing here changes state, and only the
// public catalog is ever returned.
func (d decoys) api(r Request, f *Finding, records func() []Item) (Reply, string) {
	known := f.Has(TokenUsed, KeyUsed, CredentialUsed, RecordUsed)
	path := strings.TrimSuffix(r.Path, "/")
	switch {
	case path == "/api" && r.Method == "GET":
		return jsonReply(map[string]string{"records": "/api/records", "review": "/api/review", "schema": "/openapi.json"}), "api"
	case !known:
		return denied(401, keyHeader+" required"), "api"
	case mutates(r.Method):
		f.Add(Restricted)
		return denied(403, "Operator role required"), "api_restricted"
	case path == "/api/records" && f.Has(KeyUsed):
		return jsonReply(map[string]any{"records": records()}), "api"
	}
	return denied(403, "Operator role required"), "api"
}

// submitted reports whether a login attempt carried any value at all.
func submitted(body string) bool {
	return strings.ContainsAny(body, "=:") && len(strings.TrimSpace(body)) > 4
}

func mutates(method string) bool { return method != "GET" && method != "HEAD" && method != "OPTIONS" }

func under(path, root string) bool { return path == root || strings.HasPrefix(path, root+"/") }

func anyOf(list []string, path string) bool { return slices.Contains(list, path) }

func sitemap(r Request, c Catalog) Reply {
	scheme := "http://"
	if r.Secure {
		scheme = "https://"
	}
	base := scheme + template.HTMLEscapeString(r.Host)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
	for _, path := range append([]string{"/", "/about"}, urls(c)...) {
		b.WriteString("<url><loc>" + base + path + "</loc></url>")
	}
	b.WriteString("</urlset>")
	return respond(200, "application/xml; charset=utf-8", b.String())
}

func urls(c Catalog) (out []string) {
	for _, it := range c.Items {
		out = append(out, it.URL)
	}
	return
}
