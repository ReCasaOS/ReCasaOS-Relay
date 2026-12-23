package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/ReCasaOS/recasaos-relay/internal/meter"
	"github.com/ReCasaOS/recasaos-relay/internal/store"
)

// boxPanel is the panel row of node id: from its id to the end of the row.
func boxPanel(t *testing.T, body, id string) string {
	t.Helper()
	return between(t, body, `<tr class="box" id="box-`+id+`"`, "</tr>")
}

func TestBoxPanelShowsWhatTheRelayKnows(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	one := e.nodeID(t, "f-aaaa", "b-one")
	other := e.hs.AddNode("f-aaaa", "b-other", true)
	e.hs.SetNodeInfo("f-aaaa", "b-one", []string{"100.64.0.1", "fd7a::1"}, t0.Add(-2*time.Hour), t0.Add(72*time.Hour))
	e.usage(t, store.UsageSample{FleetID: "aaaa", NodeID: one, Rx: 2e9}, store.UsageSample{FleetID: "aaaa", NodeID: other, Rx: 5e9})
	e.shared(t, t0.Add(-5*time.Minute), store.UsageSample{FleetID: "aaaa", NodeID: one, Rx: 3e9})
	if err := e.st.SetBoxKey(ctx, "aaaa", one, "key-one", t0); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ClaimName(ctx, one, "boxa", t0); err != nil {
		t.Fatal(err)
	}
	e = e.with(t, 0, fakeMeter{OK: true, At: t0, Nodes: map[string]meter.Rate{one: {Up: 1500, Down: 200e3}}})

	body := get(t, e, "/admin/?range=1h&box="+one)
	if !strings.Contains(body, `<details data-id="aaaa" id="fleet-aaaa" open`) {
		t.Error("the fleet holding the box is not open")
	}
	panel := boxPanel(t, body, one)
	for _, want := range []string{"<code>aaaa</code>", "<dd>box</dd>", "100.64.0.1, fd7a::1", "<dd>online</dd>", "expires in 3 d",
		"2.0 GB", "3.0 GB", "↓ 200.0 kB/s", "↑ 1.5 kB/s", "<code>boxa</code>", "<svg", "<polygon", "b-one"} {
		if !strings.Contains(panel, want) {
			t.Errorf("panel lacks %q:\n%s", want, panel)
		}
	}
	// The chart is this box's alone, not the fleet's.
	if strings.Contains(panel, "b-other") {
		t.Errorf("the box chart shows another node:\n%s", panel)
	}
	for _, no := range []string{"route", "latency", "DERP", "direct"} {
		if strings.Contains(strings.ToLower(panel), strings.ToLower(no)) {
			t.Errorf("panel claims %q, which the relay does not know", no)
		}
	}
	// The row keeps its anchors and stays apart from the panel.
	row := between(t, body, `data-node-id="`+one+`"`, "</tr>")
	for _, want := range []string{`data-up-month="2000000000"`, `data-shared-bytes="3000000000"`} {
		if !strings.Contains(row, want) {
			t.Errorf("row lacks %q: %s", want, row)
		}
	}
	// The selected name closes the panel; another opens its own; range links keep the box.
	for _, want := range []string{`<a href="?range=1h#fleet-aaaa" aria-expanded="true">b-one</a>`,
		`<a href="?range=1h&amp;box=` + other + `#box-` + other + `">b-other</a>`,
		`<a href="?range=24h&amp;box=` + one + `#box-` + one + `">24 h</a>`,
		`<a href="?range=1h&amp;kind=shared&amp;box=` + one + `#box-` + one + `">shared</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// Another fleet's range links do not carry the box: they would scroll back to it.
	if tabs := between(t, body[strings.Index(body, `<details data-id="bbbb"`):], `<div class="tabs">`, "</div>"); strings.Contains(tabs, "box=") {
		t.Errorf("fleet bbbb's links carry the box: %s", tabs)
	}
	// kind=shared: the box chart follows it.
	if p := boxPanel(t, get(t, e, "/admin/?range=1h&kind=shared&box="+one), one); !strings.Contains(p, "<polygon") || !strings.Contains(p, "shared rate per node") {
		t.Errorf("shared box chart:\n%s", p)
	}
}

func TestBoxPanelSaysWhatIsUnknown(t *testing.T) {
	e := setup(t) // no meter
	two := e.nodeID(t, "f-bbbb", "b-two")
	panel := boxPanel(t, get(t, e, "/admin/?box="+two), two)
	for _, want := range []string{"offline", "last seen unknown", "does not expire", "not measured", "no shared name"} {
		if !strings.Contains(panel, want) {
			t.Errorf("panel lacks %q:\n%s", want, panel)
		}
	}
	e.hs.SetNodeInfo("f-bbbb", "b-two", nil, t0.Add(-3*time.Hour), time.Time{})
	if panel := boxPanel(t, get(t, e, "/admin/?box="+two), two); !strings.Contains(panel, "offline · last seen 3 h ago") {
		t.Errorf("last seen not shown:\n%s", panel)
	}
	e = e.with(t, 0, fakeMeter{OK: false})
	if panel := boxPanel(t, get(t, e, "/admin/?box="+two), two); !strings.Contains(panel, "unknown · metering unavailable") {
		t.Errorf("metering down not said:\n%s", panel)
	}
}

func TestBoxPanelOfADevice(t *testing.T) {
	e := setup(t)
	id := e.addDevice(t, "aaaa", "phone-x") // added at t0
	panel := boxPanel(t, get(t, e, "/admin/?box="+id), id)
	for _, want := range []string{"<dd>device</dd>", "<dt>Added</dt>"} {
		if !strings.Contains(panel, want) {
			t.Errorf("panel lacks %q:\n%s", want, panel)
		}
	}
	one := e.nodeID(t, "f-aaaa", "b-one")
	if strings.Contains(boxPanel(t, get(t, e, "/admin/?box="+one), one), "<dt>Added</dt>") {
		t.Error("a box shows a date added, which the relay does not keep")
	}
}

func TestBoxPanelUnknownBox(t *testing.T) {
	e := setup(t)
	for _, q := range []string{"nope", `"><script>`, ""} {
		body := get(t, e, "/admin/?box="+q)
		if strings.Contains(body, `class="box"`) || strings.Contains(body, "box=nope") || strings.Contains(body, `id="fleet-aaaa" open`) || strings.Contains(body, `id="fleet-bbbb" open`) {
			t.Errorf("box=%q rendered a panel or echoed the id", q)
		}
	}
}

func TestBoxPanelReaderHasNoForm(t *testing.T) {
	e := setup(t)
	const tok = "reader-token-0123456789abcdef0123"
	sum := sha256.Sum256([]byte(tok))
	if _, err := e.st.AddAdminToken(context.Background(), store.AdminToken{Name: "ro", Hash: hex.EncodeToString(sum[:]), Role: "reader", Created: t0.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	one := e.nodeID(t, "f-aaaa", "b-one")
	w := e.do("GET", "/admin/?box="+one, tok, nil)
	if w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	body := w.Body.String()
	panel := boxPanel(t, body, one)
	if !strings.Contains(panel, "<code>aaaa</code>") {
		t.Errorf("reader panel:\n%s", panel)
	}
	if strings.Contains(body, "<form") || strings.Contains(body, "<button") {
		t.Error("a reader sees a form or a button")
	}
}
