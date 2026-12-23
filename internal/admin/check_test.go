package admin

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ReCasaOS/recasaos-relay/internal/headscale"
	"github.com/ReCasaOS/recasaos-relay/internal/store"
)

// healthy is a relay with nothing to check.
func healthy() checkInput {
	return checkInput{Now: t0, Metering: true, Live: true, JournalOn: true, DiskPct: 40, DiskOK: true,
		Fleets: []fleetView{{ID: "aaaa", Nodes: []nodeView{{Node: headscale.Node{Expiry: t0.Add(30 * 24 * time.Hour)}}}}}}
}

func texts(items []checkItem) string {
	var b []string
	for _, it := range items {
		b = append(b, it.Text+" → "+it.Href)
	}
	return strings.Join(b, "\n")
}

func TestAttentionNothing(t *testing.T) {
	if got := attention(healthy()); len(got) != 0 {
		t.Fatalf("a healthy relay has points:\n%s", texts(got))
	}
	// Metering and disk left out by configuration (no meter, not Linux) are not points.
	in := healthy()
	in.Metering, in.Live, in.DiskOK = false, false, false
	if got := attention(in); len(got) != 0 {
		t.Fatalf("%s", texts(got))
	}
}

// Each point: present when its cause is, absent otherwise (TestAttentionNothing), with its link.
func TestAttentionPoints(t *testing.T) {
	for _, c := range []struct {
		name, text, href string
		set              func(*checkInput)
	}{
		{"metering", "Metering unavailable", "", func(in *checkInput) { in.Live = false }},
		{"headscale", "Headscale did not answer for 2 fleets", "#fleet-bbbb", func(in *checkInput) {
			in.Fleets = append(in.Fleets, fleetView{ID: "bbbb", Err: true}, fleetView{ID: "cccc", Err: true})
		}},
		{"journal off", "The journal is off", "/admin/journal", func(in *checkInput) { in.JournalOn = false }},
		{"journal lost", "The journal lost lines in the last 24 hours", "/admin/journal", func(in *checkInput) { in.JournalLost = t0.Add(-2 * time.Hour) }},
		{"disk", "The data disk is 91 % full", "", func(in *checkInput) { in.DiskPct = 91 }},
		{"feed failing", "External list Spamhaus has failed for over a day: last download 25 h ago", "/admin/protection#feeds", func(in *checkInput) {
			in.Feeds = []store.Feed{{Name: "Spamhaus", Enabled: true, LastOK: t0.Add(-25 * time.Hour), FailSince: t0.Add(-24*time.Hour - time.Minute), LastError: "status 500"}}
		}},
		{"feed never", "External list Mine has never downloaded", "/admin/protection#feeds", func(in *checkInput) {
			in.Feeds = []store.Feed{{Name: "Mine", Enabled: true, LastError: "no such host"}}
		}},
		{"auto bans", "120 automatic bans today", "/admin/protection#manual", func(in *checkInput) { in.AutoToday = 120 }},
		{"reference over", "Fleet aaaa has passed the monthly reference", "#fleet-aaaa", func(in *checkInput) { in.Fleets[0].RefClass, in.Fleets[0].RefPct = "over", 100 }},
		{"reference warn", "Fleet aaaa has used 85 % of the monthly reference", "#fleet-aaaa", func(in *checkInput) { in.Fleets[0].RefClass, in.Fleets[0].RefPct = "warn", 85 }},
		{"removal", "Fleet aaaa will be removed in 2 d unless a node comes online", "#fleet-aaaa", func(in *checkInput) { in.Fleets[0].RemoveAt = t0.Add(50 * time.Hour) }},
		{"keys", "Fleet aaaa: 1 node key expired, 1 expires within 7 days", "#fleet-aaaa", func(in *checkInput) {
			in.Fleets[0].Nodes = []nodeView{{Node: headscale.Node{Expiry: t0.Add(-time.Hour)}}, {Node: headscale.Node{Expiry: t0.Add(3 * 24 * time.Hour)}}}
		}},
	} {
		in := healthy()
		c.set(&in)
		got := attention(in)
		if len(got) != 1 || !strings.HasPrefix(got[0].Text, c.text) || got[0].Href != c.href {
			t.Errorf("%s:\n%s", c.name, texts(got))
		}
	}
}

// Below the thresholds: no point.
func TestAttentionThresholds(t *testing.T) {
	in := healthy()
	in.DiskPct, in.AutoToday = 85, autoBansDayWarn
	in.JournalLost = t0.Add(-25 * time.Hour)
	in.Fleets[0].RemoveAt = t0.Add(4 * 24 * time.Hour)
	in.Feeds = []store.Feed{
		{Name: "recent", Enabled: true, LastOK: t0.Add(-23 * time.Hour), FailSince: t0.Add(-23 * time.Hour), LastError: "x"},
		// a list that succeeded long ago, sat disabled, and just failed its first try: not a day of failures
		{Name: "paused", Enabled: true, EverySec: 86400, LastOK: t0.Add(-96 * time.Hour), FailSince: t0.Add(-time.Minute), LastError: "x"},
		{Name: "off", Enabled: false, LastError: "x"},
		{Name: "fine", Enabled: true, LastOK: t0.Add(-48 * time.Hour)},
	}
	if got := attention(in); len(got) != 0 {
		t.Fatalf("%s", texts(got))
	}
}

func TestStatusLine(t *testing.T) {
	for _, c := range []struct {
		fleets, online, nodes, points int
		want                          string
	}{
		{18, 26, 28, 3, "18 fleets, 26 of 28 boxes online. 3 things to check."},
		{1, 1, 1, 1, "1 fleet, 1 of 1 box online. 1 thing to check."},
		{0, 0, 0, 0, "0 fleets, 0 of 0 boxes online. Nothing to check."},
	} {
		if got := statusLine(c.fleets, c.online, c.nodes, c.points); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestIndexShowsStatusAndPoints(t *testing.T) {
	e := setup(t)
	// Two auto bans today and one manual: only the relay's own count.
	for _, note := range []string{store.AutoNote + "traps", store.AutoNote + "404", "mine"} {
		if _, err := e.st.AddManual(context.Background(), store.ManualBan{Kind: "address", Value: "192.0.2." + itoa(int64(len(note))) + "/32", Note: note, Since: t0}); err != nil {
			t.Fatal(err)
		}
	}
	e.hs.SetNodeInfo("f-aaaa", "b-one", []string{"100.64.0.1"}, t0, t0.Add(-time.Minute))
	body := get(t, e, "/admin/")
	// setup() has no journal writer: that is one point; the expired key of b-one is the other.
	for _, want := range []string{`id="check"`, "2 fleets, 1 of 2 boxes online. 2 things to check.", "The journal is off",
		`<a href="#fleet-aaaa">Fleet aaaa: 1 node key expired`, `<details data-id="aaaa" id="fleet-aaaa"`,
		"if (target && target.tagName === 'DETAILS') target.open = true"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if i, j := strings.Index(body, `id="check"`), strings.Index(body, `<div class="stats">`); i < 0 || i > j {
		t.Error("the status is not above the tiles")
	}
}

func TestIndexCountsAutoBansToday(t *testing.T) {
	e := setup(t).withDeps(t, func(d *Deps) { d.JournalLost = func() time.Time { return time.Time{} } })
	ctx := context.Background()
	for i := 0; i < autoBansDayWarn+1; i++ {
		since := t0
		if i == 0 {
			since = t0.Add(-13 * time.Hour) // yesterday (UTC): not counted
		}
		if _, err := e.st.AddManual(ctx, store.ManualBan{Kind: "address", Value: "10.0." + itoa(int64(i/256)) + "." + itoa(int64(i%256)) + "/32", Note: store.AutoNote + "x", Since: since}); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(get(t, e, "/admin/"), "automatic bans today") {
		t.Fatal("the threshold itself is flagged")
	}
	if _, err := e.st.AddManual(ctx, store.ManualBan{Kind: "address", Value: "10.9.9.9/32", Note: store.AutoNote + "x", Since: t0}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(get(t, e, "/admin/"), itoa(autoBansDayWarn+1)+" automatic bans today") {
		t.Fatal("over the threshold, not flagged")
	}
}
