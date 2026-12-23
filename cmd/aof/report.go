package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"github.com/AOF-Tracker/aof-honeypot-go/internal/site"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
)

// report consumes the application's own JSONL on stdin. Keep this offline so
// there is no management interface or event history on the public site.
func report(in io.Reader, out io.Writer) error {
	type summary struct {
		peak  site.Event
		count int
	}
	rows := map[string]*summary{}
	scan := bufio.NewScanner(in)
	total := 0
	outcomes := map[string]int{}
	for scan.Scan() {
		var e site.Event
		if err := json.Unmarshal(scan.Bytes(), &e); err != nil || len(e.Source) != 24 || e.Level == "" {
			return fmt.Errorf("expected an application JSON event on line %d", total+1)
		}
		total++
		switch e.Outcome {
		case "evidence_incomplete", "replay", "suppressed":
			outcomes[e.Outcome]++
		}
		s := rows[e.Source]
		if s == nil {
			s = &summary{peak: e}
			rows[e.Source] = s
		}
		if e.Score > s.peak.Score || (e.Score == s.peak.Score && e.Qualified && !s.peak.Qualified) {
			s.peak = e
		}
		s.count++
	}
	if err := scan.Err(); err != nil {
		return err
	}
	levels := map[string]int{}
	var ranked []*summary
	for _, s := range rows {
		levels[s.peak.Level]++
		if s.peak.Level != "observe" {
			ranked = append(ranked, s)
		}
	}
	slices.SortFunc(ranked, func(a, b *summary) int {
		if a.peak.Score != b.peak.Score {
			return b.peak.Score - a.peak.Score
		}
		return strings.Compare(a.peak.Source, b.peak.Source)
	})
	fmt.Fprintf(out, "%d requests in %d source windows. %d alert, %d review, %d observe.\n", total, len(rows), levels["alert"], levels["review"], levels["observe"])
	var codes []string
	for code := range outcomes {
		codes = append(codes, code)
	}
	slices.Sort(codes)
	for _, code := range codes {
		fmt.Fprintf(out, "%s %d\n", code, outcomes[code])
	}
	if len(ranked) == 0 {
		return nil
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PEAK UTC\tSOURCE\tSITE\tREQUESTS\tLEVEL\tSCORE\tEVIDENCE")
	for _, s := range ranked {
		e := s.peak
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\t%d\t%s\n", time.Unix(e.Time, 0).UTC().Format(time.DateTime), e.Source, e.Site, s.count, e.Level, e.Score, strings.Join(e.Reasons, ", "))
	}
	return w.Flush()
}
