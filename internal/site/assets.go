package site

import (
	_ "embed"
	"fmt"
	"strings"
)

//go:embed assets/app.js
var browser string

//go:embed assets/style.css
var css string

func browserScript(receipt, feed string) string {
	return strings.NewReplacer("RECEIPT_KEY", receipt, "FEED_PATH", feed).Replace(browser)
}

const icon = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><rect width="40" height="40" rx="9" fill="#1a1b19"/><path fill="#fff" d="m4 16 18-9 14 7-18 9zM4 22l4-2 10 5 14-7 4 2-18 9zM4 28l4-2 10 5 14-7 4 2-18 9z"/></svg>`

func Asset(path, method string) *Reply {
	if method != "GET" && method != "HEAD" {
		return nil
	}
	mime := "image/svg+xml"
	var data string
	switch path {
	case "/assets/site.css":
		mime = "text/css; charset=utf-8"
		data = css
	case "/favicon.svg", "/favicon.ico":
		data = icon
	default:
		if !strings.HasPrefix(path, "/images/") || len(path) > 16 {
			return nil
		}
		var n, p int
		if _, err := fmt.Sscanf(path, "/images/%d-%d.svg", &n, &p); err != nil || n < 0 || n >= 12 || p < 0 || p >= 4 || path != fmt.Sprintf("/images/%d-%d.svg", n, p) {
			return nil
		}
		data = art(n, p)
	}
	if method == "HEAD" {
		data = ""
	}
	r := respond(200, mime, data)
	r.Headers["Cache-Control"] = "public, max-age=86400"
	return &r
}

// Vector plates are composed entirely from internal paths and fixed inks.
func art(n, p int) string {
	inks := [][5]string{
		{"#f8e8c8", "#fa572c", "#182d58", "#487ca0", "#fbb85c"},
		{"#f3edda", "#ef714e", "#263f38", "#699986", "#eebe54"},
		{"#f5d9d7", "#ff683f", "#351451", "#7f68be", "#f7ae29"},
		{"#eeebdc", "#db3825", "#1d262a", "#3960cf", "#ffae39"},
	}[p]
	var b strings.Builder
	draw := func(s string, args ...any) { fmt.Fprintf(&b, s, args...) }
	draw(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 640" preserveAspectRatio="xMidYMid slice"><defs><filter id="grain"><feTurbulence type="fractalNoise" baseFrequency=".55" numOctaves="3" stitchTiles="stitch"/></filter></defs>`)
	rect := func(c string) { draw(`<path fill="%s" d="M0 0H900V640H0Z"/>`, c) }
	rect("PAPER")
	switch n {
	case 0, 4, 8:
		if n == 4 {
			rect("#f5b593")
		}
		if n == 8 {
			rect("#dfdbcd")
		}
		draw(`<circle cx="%d" cy="%d" r="%d" fill="RED"/>`, 580-n*28, 247-n*6, 140-n*5)
		draw(`<path fill="BLUE" d="M0 324 100 274 155 283 283 236 358 289 472 316 545 350 900 365V640H0Z"/>
  <path fill="DARK" d="M0 195Q90 226 132 284T250 338L383 391H0Z"/>
  <path fill="BLUE" d="M0 380H900V640H0Z"/>
  <path fill="PAPER" d="M0 357H900V372L580 368 365 379 0 375Z"/>`)
		for i := range 28 {
			x := 580 - n*28 + (i * 29 % 59) - 30
			w := (140 - i*4) * (i%4 + 4) / 6
			draw(`<path fill="PAPER" d="M%d %dl%d 2 -%d 4Z"/>`, x-w, 377+i*9, w*2+22, w*2)
		}
		draw(`<path fill="DARK" d="M900 265Q806 291 759 336L660 374H900ZM0 407Q186 437 253 501T531 640H0ZM900 432Q759 453 723 498T372 640H900Z"/>
  <g fill="none" stroke="DARK" stroke-width="5" stroke-linecap="round"><path d="M231 142q23 1 34 17 13-23 40-24M320 103q12 0 23 10 9-14 26-14M342 185q15-2 24 9 7-12 22-15"/></g>`)
		for i := range 18 {
			x := i*11 - 10
			y := 237 + i*7
			h := 68 - i*2 + (i*17)%46
			draw(`<path fill="DARK" transform="translate(%d %d) scale(%g)" d="M-24 0 0-100 22 0ZM-16-37 0-115 16-37Z"/>`, x, y, float64(h)/100)
		}
	case 1, 5:
		rect("#f5af94")
		draw(`<g transform="rotate(%d 450 320)"><rect x="128" y="96" width="638" height="300" rx="150" fill="RED"/><rect x="187" y="258" width="630" height="302" rx="151" fill="DARK"/><circle cx="356" cy="277" r="146" fill="PAPER"/><path d="M210 277a146 146 0 0 0 292 0" fill="GOLD"/><circle cx="645" cy="320" r="78" fill="BLUE"/></g>`, -34+n*12)
	case 2, 6, 10:
		rect([]string{"#173e34", "#dc5c32", "#283a61"}[n/4])
		draw(`<circle cx="679" cy="166" r="85" fill="GOLD"/>`)
		for i := range 4 {
			draw(`<g transform="translate(%d 710) rotate(%d)" fill="%s"><path d="M-7 0Q54-299 0-660Q67-299 8 0Z"/>`, 105+i*201, 18-(n*3+i*41)%46, []string{"#8cb789", "#ff9b72", "#e6dfaf", "#9eaa59"}[(i+n)%4])
			for j := range 6 {
				draw(`<path transform="translate(%d %d) scale(%d 1)" d="M0 0Q-13-121 147-159Q152-15 0 0"/>`, 15+j*3, -116-j*83, 1-2*(j%2))
			}
			draw("</g>")
		}
	case 3, 7:
		rect("GOLD")
		for i := range 13 {
			r := 392 - i*29
			draw(`<path d="M%d 670V395a%d %d 0 1 1 %d 0V670Z" fill="%s"/>`, 450-r, r, r, r*2, []string{"DARK", "RED", "PAPER", "BLUE"}[(i+n/4)%4])
		}
	case 9:
		rect("BLUE")
		for i := range 22 {
			draw(`<path stroke="%s" stroke-width="24" fill="none" d="M-50 %dq200-230 474 0t560-20"/>`, []string{"PAPER", "DARK", "RED", "GOLD"}[i%4], i*39-84)
		}
	case 11:
		for i := range 6 {
			for j := range 5 {
				draw(`<g transform="translate(%d %d) rotate(%d)"><circle r="74" fill="BLUE"/><path d="M-74 0a74 74 0 0 0 148 0" fill="%s"/></g>`, i*150+75, j*150+20, 90*((i+j)%4), []string{"GOLD", "DARK", "RED"}[(i+j)%3])
			}
		}
	}
	draw(`<path filter="url(#grain)" opacity=".28" d="M0 0H900V640H0Z"/></svg>`)
	return strings.NewReplacer("PAPER", inks[0], "RED", inks[1], "DARK", inks[2], "BLUE", inks[3], "GOLD", inks[4]).Replace(b.String())
}
