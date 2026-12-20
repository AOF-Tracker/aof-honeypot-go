package site

import "strings"

// Only the four decoy resources can carry a visit between requests. A link
// never restores the visit cookie, saved items, or any other browser state.
type references struct {
	ui, archive, preview, export string
}

func (v references) scriptPath() string  { return "/assets/" + v.ui + ".js" }
func (v references) archivePath() string { return "/archive/" + v.archive + ".json" }

func (a *Engine) references(source, owner string) references {
	ref := func(kind string) string {
		if owner == "" {
			return a.token(kind, source)
		}
		// The handle is opaque and lasts at most one source window. Bind
		// each purpose separately so one URL cannot mint another.
		return owner + "." + a.token(kind, source, owner)
	}
	return references{ref("ui"), ref("archive"), "/preview/" + ref("preview"), "/exports/" + ref("export")}
}

// Recover a shadow visit only from a complete, authenticated path. The
// handle by itself is untrusted. A supplied cookie must always match.
func (a *Engine) visitReferences(r Request, source, id string, known bool) (references, string, bool) {
	if !r.Shadow {
		return a.references(source, ""), a.token("session", source, id), known
	}
	owner := a.token("shadow-session", source, id)
	if !known && r.Cookie == "" && len(r.Path) <= 128 {
		_, name, _ := strings.Cut(strings.TrimPrefix(r.Path, "/"), "/")
		if handle, _, ok := strings.Cut(name, "."); ok && len(handle) == 24 {
			links := a.references(source, handle)
			switch r.Path {
			case links.scriptPath(), links.archivePath(), links.preview, links.export:
				return links, handle, true
			}
		}
	}
	return a.references(source, owner), owner, known
}
