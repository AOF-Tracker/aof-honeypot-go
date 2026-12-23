package site

import (
	"bytes"
	_ "embed"
	"html/template"
	"math/bits"
	"strconv"
	"strings"
)

type view struct {
	Catalog
	Page, Heading, Search, Filter, Notice string
	Script, Archive                       string
	Count, Number, Prev, Next             int
	Feature                               Item
	Shown                                 []Item
	Home                                  bool
}

//go:embed assets/site.html
var html string
var tmpl = template.Must(template.New("site").Parse(html))

func (a *Engine) page(r Request, v visit, c Catalog, d decoys, name, notice string) (Reply, string) {
	params := query(r.Query)
	p := view{Catalog: c, Script: d.script, Archive: d.archive, Notice: notice, Count: bits.OnesCount(uint(v.Saved)), Heading: c.Title}
	p.Search = strings.TrimSpace(params.Get("q"))
	if len(p.Search) > 80 {
		return respond(400, plain, "Please shorten your search."), "search"
	}
	for _, tag := range c.Tags {
		if tag == params.Get("type") {
			p.Filter = tag
		}
	}
	for i, it := range c.Items {
		it.Saved = v.Saved&it.Bit != 0
		verb := "add"
		if it.Saved {
			verb = "remove"
		}
		it.Action = "/saved/" + it.ID + "/" + a.token("save", r.Host, v.ID, it.ID) + "?" + verb
		c.Items[i] = it
	}
	status := 200
	switch r.Path {
	case "/login":
		p.Page = name
		p.Heading = "Staff sign in"
	case "/":
		p.Page = "collection"
		if p.Search != "" {
			p.Page = "search"
			p.Heading = "Search results"
		}
		p.Home = p.Filter == "" && p.Search == ""
		j, _ := strconv.Atoi(params.Get("feature"))
		if j < 0 || j > 3 {
			j = 0
		}
		p.Number = j + 1
		p.Prev = (j + 3) % 4
		p.Next = (j + 1) % 4
		p.Feature = c.Items[j]
		for i, it := range c.Items {
			if p.Home && c.Layout != 1 && i == j {
				continue
			}
			if it.matches(p.Search, p.Filter) {
				p.Shown = append(p.Shown, it)
			}
		}
	case "/about":
		p.Page = "about"
		p.Heading = "About " + p.Brand
	case "/saved":
		p.Page = "saved"
		p.Heading = "Saved"
		for _, it := range c.Items {
			if it.Saved {
				p.Shown = append(p.Shown, it)
			}
		}
	default:
		p.Page = "missing"
		p.Heading = "Page not found"
		status = 404
		for _, it := range c.Items {
			if r.Path == it.URL {
				p.Page = "detail"
				p.Heading = it.Title
				p.Feature = it
				status = 200
			}
		}
		if status == 200 {
			for _, it := range c.Items {
				if it.ID != p.Feature.ID && it.Tag == p.Feature.Tag {
					p.Shown = append(p.Shown, it)
				}
			}
		}
	}
	var b bytes.Buffer
	if err := tmpl.Execute(&b, p); err != nil {
		return respond(500, plain, "Unable to load this page."), "error"
	}
	return respond(status, "text/html; charset=utf-8", b.String()), p.Page
}
