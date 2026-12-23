package admin

import (
	"context"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/ReCasaOS/recasaos-relay/internal/store"
)

// Thresholds of the "to check" list.
const (
	diskWarnPct     = 85
	autoBansDayWarn = 100 // automatic bans since 00:00 UTC
	removalWarn     = 3 * 24 * time.Hour
	keyWarn         = 7 * 24 * time.Hour
	feedFailWarn    = 24 * time.Hour
	journalLostWarn = 24 * time.Hour
)

// checkItem is one thing the operator should look at: a plain sentence and where to look.
type checkItem struct{ Text, Href string }

// checkInput is what the relay already knows when /admin is built; the list is computed from it at
// each load, so a point goes away by itself once its cause does. Nothing is sent anywhere.
type checkInput struct {
	Now    time.Time
	Fleets []fleetView
	// Metering: a meter is configured; Live: it answered.
	Metering, Live bool
	// JournalOn: the journal writer is open; JournalLost: when it last lost a line, zero if never.
	JournalOn   bool
	JournalLost time.Time
	Feeds       []store.Feed
	AutoToday   int
	// DiskPct is how full the data disk is, when DiskOK (Linux only).
	DiskPct int
	DiskOK  bool
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// statusLine is the sentence above the tiles.
func statusLine(fleets, online, nodes, points int) string {
	s := plural(fleets, "fleet", "fleets") + ", " + strconv.Itoa(online) + " of " + plural(nodes, "box", "boxes") + " online. "
	if points == 0 {
		return s + "Nothing to check."
	}
	return s + plural(points, "thing", "things") + " to check."
}

func attention(in checkInput) []checkItem {
	var out []checkItem
	add := func(text, href string) { out = append(out, checkItem{text, href}) }
	if in.Metering && !in.Live {
		add("Metering unavailable: derper does not answer, so the traffic figures are not live.", "")
	}
	var down []string
	for _, f := range in.Fleets {
		if f.Err {
			down = append(down, f.ID)
		}
	}
	if len(down) > 0 {
		their := "their"
		if len(down) == 1 {
			their = "its"
		}
		add("Headscale did not answer for "+plural(len(down), "fleet", "fleets")+": "+their+" nodes are not listed.", "#fleet-"+down[0])
	}
	switch {
	case !in.JournalOn:
		add("The journal is off: LOG_DIR is empty or could not be opened (see the container log).", "/admin/journal")
	case !in.JournalLost.IsZero() && in.Now.Sub(in.JournalLost) < journalLostWarn:
		add("The journal lost lines in the last 24 hours: the disk may be full or too slow.", "/admin/journal")
	}
	if in.DiskOK && in.DiskPct > diskWarnPct {
		add("The data disk is "+strconv.Itoa(in.DiskPct)+" % full.", "")
	}
	for _, f := range in.Feeds {
		switch {
		case !f.Enabled || f.LastError == "": // the error text is never shown here: it may hold a key of the URL
		case f.LastOK.IsZero():
			add("External list "+f.Name+" has never downloaded.", "/admin/protection#feeds")
		// A list is only retried every EverySec: past one period plus a day, its tries have failed for a day.
		case in.Now.Sub(f.LastOK) > feedFailWarn+time.Duration(f.EverySec)*time.Second:
			add("External list "+f.Name+" has failed for over a day: last download "+ago(f.LastOK, in.Now)+".", "/admin/protection#feeds")
		}
	}
	if in.AutoToday > autoBansDayWarn {
		add(strconv.Itoa(in.AutoToday)+" automatic bans today: more than "+strconv.Itoa(autoBansDayWarn)+".", "/admin/protection#manual")
	}
	for _, f := range in.Fleets {
		at := "#fleet-" + f.ID
		switch f.RefClass {
		case "over":
			add("Fleet "+f.ID+" has passed the monthly reference.", at)
		case "warn":
			add("Fleet "+f.ID+" has used "+strconv.Itoa(f.RefPct)+" % of the monthly reference.", at)
		}
		if !f.RemoveAt.IsZero() && f.RemoveAt.Before(in.Now.Add(removalWarn)) {
			when := "at the next janitor pass"
			if f.RemoveAt.After(in.Now) {
				when = until(f.RemoveAt, in.Now)
			}
			add("Fleet "+f.ID+" will be removed "+when+" unless a node comes online.", at)
		}
		var expired, soon int
		for _, n := range append(append([]nodeView(nil), f.Nodes...), f.Devices...) {
			switch {
			case n.Expiry.IsZero():
			case !in.Now.Before(n.Expiry):
				expired++
			case n.Expiry.Before(in.Now.Add(keyWarn)):
				soon++
			}
		}
		if expired+soon > 0 {
			var parts []string
			if expired > 0 {
				parts = append(parts, plural(expired, "node key expired", "node keys expired"))
			}
			switch {
			case soon > 0 && expired > 0:
				parts = append(parts, plural(soon, "expires within 7 days", "expire within 7 days"))
			case soon > 0:
				parts = append(parts, plural(soon, "node key expires within 7 days", "node keys expire within 7 days"))
			}
			text := "Fleet " + f.ID + ": " + parts[0]
			if len(parts) == 2 {
				text += ", " + parts[1]
			}
			add(text+".", at)
		}
	}
	return out
}

// checkInput gathers the inputs of attention; a read that fails leaves its points out, never the page.
func (h *handler) checkInput(ctx context.Context, now time.Time, views []fleetView, live bool) checkInput {
	in := checkInput{Now: now, Fleets: views, Metering: h.deps.Meter != nil, Live: live,
		JournalOn: h.deps.Journal != nil, JournalLost: h.deps.JournalLost()}
	if h.deps.Disk != nil {
		in.DiskPct, in.DiskOK = h.deps.Disk()
	}
	var err error
	if in.Feeds, err = h.deps.Store.Feeds(ctx); err != nil {
		log.Printf("admin: feeds: %v", err)
		in.Feeds = nil // rows read before the error would make a partial list
	}
	y, m, d := now.UTC().Date()
	day := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	bans, err := h.deps.Store.ManualBans(ctx, now)
	if err != nil {
		log.Printf("admin: manual bans: %v", err)
		bans = nil // nor a partial count
	}
	for _, b := range bans {
		if strings.HasPrefix(b.Note, store.AutoNote) && !b.Since.Before(day) {
			in.AutoToday++
		}
	}
	return in
}
