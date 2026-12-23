// Package admin is a small operator page under /admin: the fleets and nodes of this relay, and the
// two deletions an operator may need. It is mounted only when ADMIN_TOKEN is set; named tokens,
// admins or readers, are made from /admin/access.
package admin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ReCasaOS/recasaos-relay/internal/autoban"
	"github.com/ReCasaOS/recasaos-relay/internal/feeds"
	"github.com/ReCasaOS/recasaos-relay/internal/fleets"
	"github.com/ReCasaOS/recasaos-relay/internal/geo"
	"github.com/ReCasaOS/recasaos-relay/internal/headscale"
	"github.com/ReCasaOS/recasaos-relay/internal/journal"
	"github.com/ReCasaOS/recasaos-relay/internal/meter"
	"github.com/ReCasaOS/recasaos-relay/internal/protect"
	"github.com/ReCasaOS/recasaos-relay/internal/ratelimit"
	"github.com/ReCasaOS/recasaos-relay/internal/sharename"
	"github.com/ReCasaOS/recasaos-relay/internal/store"
)

// MinTokenLen: the token is the only protection of the page.
const MinTokenLen = 24

const opTimeout = 20 * time.Second

// requestsPerHour bounds failed authentications per client address: a token guess costs one.
const requestsPerHour = 120

//go:embed page.html
var pageHTML string

var funcs = template.FuncMap{
	"ago":     ago,
	"until":   until,
	"expired": func(t, now time.Time) bool { return now.After(t) },
	"join":    strings.Join,
	"dict": func(kv ...any) map[string]any {
		m := make(map[string]any, len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	},
	"bytes": func(n int64) string { return humanBytes(float64(n)) },
	"rate":  humanRate,
}

// ago formats a past instant as "now", "N min ago", "N h ago" or "N d ago".
func ago(t, now time.Time) string {
	switch d := now.Sub(t); {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + " min ago"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d.Hours())) + " h ago"
	default:
		return strconv.Itoa(int(d.Hours()/24)) + " d ago"
	}
}

// until formats a future instant (a node-key expiry) as "in N min/h/d".
func until(t, now time.Time) string {
	switch d := t.Sub(now); {
	case d < time.Hour:
		return "in " + strconv.Itoa(int(d.Minutes())) + " min"
	case d < 48*time.Hour:
		return "in " + strconv.Itoa(int(d.Hours())) + " h"
	default:
		return "in " + strconv.Itoa(int(d.Hours()/24)) + " d"
	}
}

var page = template.Must(template.New("page").Funcs(funcs).Parse(pageHTML))

// Config is what the page shows next to the live numbers.
type Config struct {
	Token         string
	NodesPerFleet int
	MaxFleets     int
	// ClientHeader names the header in which `front` puts the client address (X-Client-IP); empty:
	// the TCP peer.
	ClientHeader string
	// MonthlyReference is the monthly traffic the operator budgets, in bytes; 0: none.
	MonthlyReference int64
	// Version is the relay's own, shown at the foot of the page so the operator knows what runs; empty: left out.
	Version string
	// ConnsPerIP and ConnsPerIPPerBox are the caps `share` enforces, shown on the protection page only.
	ConnsPerIP, ConnsPerIPPerBox int
	// IdleAfter is the janitor's idle rule (IDLE_AFTER), 0 when off: a fleet that will meet it within
	// a week is flagged, so the operator sees who would go before it goes.
	IdleAfter time.Duration
}

// Deps are the same collaborators the enrolment handlers use.
type Deps struct {
	Store     store.Store
	Headscale headscale.API
	Remover   *fleets.Remover
	Now       func() time.Time // default time.Now
	// Meter feeds the traffic figures; a true nil interface when metering is off.
	Meter interface{ Live() meter.Live }
	// The protection page's collaborators; each may be nil (the page then says what is missing).
	Feeds   *feeds.Fetcher
	Geo     *geo.DB
	Protect *protect.Compiler
	// Journal receives the operator's protection actions; nil: none are written.
	Journal *journal.Writer
	// JournalReader reads the journal for /admin/journal; nil: the page says it is off.
	JournalReader *journal.Reader
	// Shutdown, closed when the server shuts down, ends the live journals (they would hold Shutdown).
	Shutdown <-chan struct{}
	// AutoBan holds the automatic bans' thresholds; a true nil interface when they are off.
	AutoBan AutoBan
	// JournalLost tells when the journal writer last lost a line (default: Journal.LastLost).
	JournalLost func() time.Time
	// Disk tells how full the data disk is, in percent; nil or ok false: unknown (not Linux).
	Disk func() (usedPct int, ok bool)
}

// AutoBan reads and changes the thresholds of the automatic bans.
type AutoBan interface {
	Thresholds() autoban.Config
	SetThresholds(autoban.Config) error
}

type handler struct {
	cfg       Config
	deps      Deps
	tokenSum  [32]byte
	nodeFetch chan struct{} // bounds the Headscale calls of one page load
	limiter   *ratelimit.Limiter
	streams   chan struct{} // live journals open
}

// New returns the admin handler. The token must be at least MinTokenLen long.
func New(cfg Config, deps Deps) (http.Handler, error) {
	if len(cfg.Token) < MinTokenLen {
		return nil, errors.New("ADMIN_TOKEN must be at least 24 characters")
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.JournalLost == nil {
		deps.JournalLost = deps.Journal.LastLost
	}
	h := &handler{cfg: cfg, deps: deps, tokenSum: sha256.Sum256([]byte(cfg.Token)), nodeFetch: make(chan struct{}, 8),
		limiter: ratelimit.New(requestsPerHour, deps.Now), streams: make(chan struct{}, maxStreams)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/{$}", h.index)
	mux.HandleFunc("POST /admin/fleets/{id}/delete", h.deleteFleet)
	mux.HandleFunc("POST /admin/fleets/{id}/nodes/{node}/remove", h.removeNode)
	mux.HandleFunc("POST /admin/share/banned", h.ban)
	mux.HandleFunc("POST /admin/share/names/{name}/revoke", h.ban)
	mux.HandleFunc("POST /admin/share/banned/{name}/delete", h.unban)
	mux.HandleFunc("GET /admin/protection", h.protection)
	mux.HandleFunc("GET /admin/journal", h.journal)
	mux.HandleFunc("GET /admin/journal/stream", h.journalStream)
	mux.HandleFunc("GET /admin/flags.woff2", flagFont)
	mux.HandleFunc("POST /admin/protection/feeds", h.addFeed)
	mux.HandleFunc("POST /admin/protection/feeds/presets/{key}", h.addPreset)
	mux.HandleFunc("POST /admin/protection/feeds/{id}", h.editFeed)
	mux.HandleFunc("POST /admin/protection/feeds/{id}/{action}", h.feedAction) // toggle, refresh, delete
	mux.HandleFunc("POST /admin/protection/manual", h.addManual)
	mux.HandleFunc("POST /admin/protection/manual/{id}/delete", h.deleteManual)
	mux.HandleFunc("POST /admin/protection/autoban", h.setAutoBan)
	mux.HandleFunc("POST /admin/protection/allow", h.addAllow)
	mux.HandleFunc("POST /admin/protection/allow/{id}/delete", h.deleteAllow)
	mux.HandleFunc("POST /admin/protection/community/lift", h.liftCommunity)
	mux.HandleFunc("POST /admin/protection/community/allow", h.allowCommunity)
	mux.HandleFunc("POST /admin/protection/asn/{asn}/ban", h.banASN)
	mux.HandleFunc("POST /admin/protection/names/{name}/{action}", h.nameAction) // suspend, resume
	mux.HandleFunc("GET /admin/access", h.access)
	mux.HandleFunc("POST /admin/access/tokens", h.createToken)
	mux.HandleFunc("POST /admin/access/tokens/{id}/revoke", h.revokeToken)
	return h.guard(mux), nil
}

// guard asks for a token (HTTP Basic: any user name, the token as password): ADMIN_TOKEN or a named
// token of /admin/access. A reader may only read: every POST and /admin/access answer 403. POSTs
// carry the CSRF field of the token presented: the browser resends Basic credentials to any site
// that makes it post here.
func (h *handler) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'")
		ip := h.client(r)
		// Checked before the token, so a correct guess past the limit is not revealed.
		if h.limiter.Blocked(ip) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		_, pass, ok := r.BasicAuth()
		var me who
		if ok {
			var err error
			if me, ok, err = h.identify(r.Context(), pass); err != nil {
				log.Printf("admin: admin tokens: %v", err)
				// Counted like a failure: a store fault must not lift the limit.
				if ok, _ := h.limiter.Allow(ip); !ok {
					http.Error(w, "too many requests", http.StatusTooManyRequests)
					return
				}
				http.Error(w, "store error", http.StatusInternalServerError)
				return
			}
		}
		if !ok {
			// A refusal here means the limiter is full of other addresses: fail closed, not an unlimited 401.
			if ok, _ := h.limiter.Allow(ip); !ok {
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="relay admin", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if me.role != roleAdmin && (r.Method == http.MethodPost || r.URL.Path == "/admin/access" || strings.HasPrefix(r.URL.Path, "/admin/access/")) {
			http.Error(w, "forbidden: this token may only read", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
			if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(me.csrf)) != 1 {
				// The protection routes answer 403; the older ones keep the 400 their callers know.
				if strings.HasPrefix(r.URL.Path, "/admin/protection/") {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), whoKey{}, me)))
	})
}

const (
	roleAdmin  = "admin"
	roleReader = "reader"
)

// who is the token a request came with: "env" for ADMIN_TOKEN (id 0), else a named token.
type who struct {
	id               int64
	name, role, csrf string
}

type whoKey struct{}

func whoOf(r *http.Request) who {
	me, _ := r.Context().Value(whoKey{}).(who)
	return me
}

// identify compares pass with ADMIN_TOKEN, then with every active named token, in constant time.
// The CSRF value is derived from the token presented, so one token's form cannot post with another.
func (h *handler) identify(ctx context.Context, pass string) (who, bool, error) {
	got := sha256.Sum256([]byte(pass))
	csrf := sha256.Sum256([]byte("csrf:" + pass))
	me := who{name: "env", role: roleAdmin, csrf: hex.EncodeToString(csrf[:])}
	// First, so a store failure never locks out the token of the .env file.
	if subtle.ConstantTimeCompare(got[:], h.tokenSum[:]) == 1 {
		return me, true, nil
	}
	ts, err := h.deps.Store.AdminTokens(ctx)
	if err != nil {
		return who{}, false, err
	}
	hash, match := []byte(hex.EncodeToString(got[:])), -1
	for i, t := range ts { // no early exit
		if subtle.ConstantTimeCompare([]byte(t.Hash), hash) == 1 {
			match = i
		}
	}
	now := h.deps.Now()
	if match < 0 || (!ts[match].Expires.IsZero() && !now.Before(ts[match].Expires)) {
		return who{}, false, nil
	}
	t := ts[match]
	if now.Sub(t.LastUsed) >= time.Minute { // the page reloads every 15 s: one write a minute is enough
		if err := h.deps.Store.TouchAdminToken(context.WithoutCancel(ctx), t.ID, now); err != nil {
			log.Printf("admin: token %d: last used: %v", t.ID, err)
		}
	}
	me.id, me.name, me.role = t.ID, t.Name, t.Role
	return me, true, nil
}

// active reports whether the token of me still opens the pages: a live journal checks it at each
// heartbeat, so a revocation also ends the streams already open. A store error keeps the stream.
func (h *handler) active(ctx context.Context, me who) bool {
	if me.id == 0 {
		return true // ADMIN_TOKEN
	}
	ts, err := h.deps.Store.AdminTokens(ctx)
	if err != nil {
		return true
	}
	for _, t := range ts {
		if t.ID == me.id {
			return t.Expires.IsZero() || h.deps.Now().Before(t.Expires)
		}
	}
	return false
}

// client is the address the rate limit counts: the one `front` set, else the TCP peer.
func (h *handler) client(r *http.Request) string {
	if v := r.Header.Get(h.cfg.ClientHeader); h.cfg.ClientHeader != "" && v != "" {
		return v
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type fleetView struct {
	ID                  string
	Created, LastOnline time.Time
	Nodes               []nodeView // boxes
	Devices             []nodeView // phones and PCs that joined by code; never counted in Online
	Online              int
	Err                 bool    // its nodes could not be listed
	Month               int64   // relayed bytes this month (Rx: what its nodes sent to the relay)
	Shared              int64   // shared bytes this month (Rx: what its boxes sent to visitors)
	Up                  float64 // live bytes/s: the sum of its listed nodes' Up
	RefPct              int     // Month against Config.MonthlyReference, capped at 100
	RefClass            string  // "", "warn" (>= 80 %) or "over" (>= 100 %)
	Chart               template.HTML
	Series              []chartSeries // the chart's legend
	RemoveAt            time.Time     // when the idle rule removes it unless a node comes online; zero: not within a week, a node online, or nodes unreadable
}

type nodeView struct {
	headscale.Node
	meter.Rate
	UpMonth     int64
	SharedMonth int64
}

// Idle: under 1 kB/s both ways, which a node's DERP keepalive alone produces.
func (n nodeView) Idle() bool { return n.Up < 1000 && n.Down < 1000 }

func (h *handler) index(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	now := h.deps.Now()
	rangeKey := r.URL.Query().Get("range")
	cr, ok := chartRanges[rangeKey]
	if !ok {
		rangeKey, cr = "1h", chartRanges["1h"]
	}
	start := cr.start(now)
	kind, series := "relayed", h.deps.Store.UsageSeries
	if r.URL.Query().Get("kind") == "shared" {
		kind, series = "shared", h.deps.Store.ShareSeries
	}
	all, err := h.deps.Store.ListFleets(ctx)
	if err != nil {
		log.Printf("admin: list fleets: %v", err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	// Like the devices below, a failure must not take the fleets down.
	names, namesErr := h.deps.Store.ListNames(ctx)
	if namesErr != nil {
		log.Printf("admin: list names: %v", namesErr)
	}
	banned, err := h.deps.Store.BannedNames(ctx)
	if err != nil {
		log.Printf("admin: banned names: %v", err)
	}
	y, m, _ := now.UTC().Date()
	totals, err := h.deps.Store.UsageTotals(ctx, time.Date(y, m, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		log.Printf("admin: usage totals: %v", err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	points, err := series(ctx, cr.res, start)
	if err != nil {
		log.Printf("admin: usage series: %v", err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	sharedTotals, err := h.deps.Store.ShareTotals(ctx, time.Date(y, m, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		log.Printf("admin: share totals: %v", err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	var live meter.Live
	if h.deps.Meter != nil {
		if live = h.deps.Meter.Live(); !live.OK {
			live.Nodes = nil
		}
	}
	// A failure here must not take the whole page down: the operator still needs the fleets, so
	// every node is then shown as a box.
	devices, devErr := h.deps.Store.AllDevices(ctx)
	if devErr != nil {
		log.Printf("admin: list devices: %v", devErr)
	}
	known := map[string]bool{}
	for _, f := range all {
		known[f.ID] = true
	}
	var monthTotal, deleted, deletedShared int64
	var upNow float64
	fleetMonth, nodeMonth := map[string]int64{}, map[[2]string]int64{}
	for _, t := range totals {
		monthTotal += t.Rx
		fleetMonth[t.FleetID] += t.Rx
		nodeMonth[[2]string{t.FleetID, t.NodeID}] += t.Rx
		if !known[t.FleetID] {
			deleted += t.Rx
		}
	}
	var sharedTotal int64
	fleetShared, nodeShared := map[string]int64{}, map[[2]string]int64{}
	for _, t := range sharedTotals {
		sharedTotal += t.Rx
		if !known[t.FleetID] {
			deletedShared += t.Rx
		}
		fleetShared[t.FleetID] += t.Rx
		nodeShared[[2]string{t.FleetID, t.NodeID}] += t.Rx
	}
	for _, rt := range live.Nodes {
		upNow += rt.Up
	}
	fleetPoints := map[string][]store.UsagePoint{}
	for _, p := range points {
		fleetPoints[p.FleetID] = append(fleetPoints[p.FleetID], p)
	}
	sort.Slice(all, func(i, j int) bool {
		if a, b := fleetMonth[all[i].ID], fleetMonth[all[j].ID]; a != b {
			return a > b
		}
		if a, b := fleetShared[all[i].ID], fleetShared[all[j].ID]; a != b {
			return a > b
		}
		return all[i].LastOnline.After(all[j].LastOnline)
	})
	views := make([]fleetView, len(all))
	var wg sync.WaitGroup
	for i, f := range all {
		views[i] = fleetView{ID: f.ID, Created: f.CreatedAt, LastOnline: f.LastOnline, Month: fleetMonth[f.ID], Shared: fleetShared[f.ID]}
		if ref := h.cfg.MonthlyReference; ref > 0 {
			pct := float64(views[i].Month) / float64(ref) * 100
			views[i].RefPct = int(min(pct, 100))
			switch {
			case pct >= 100:
				views[i].RefClass = "over"
			case pct >= 80:
				views[i].RefClass = "warn"
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.nodeFetch <- struct{}{}
			defer func() { <-h.nodeFetch }()
			ns, err := h.deps.Headscale.ListNodes(ctx, f.HeadscaleUser)
			if err != nil {
				if r.Context().Err() == nil { // the browser left mid-render: not worth a line per fleet
					log.Printf("admin: fleet %s: list nodes: %v", f.ID, err)
				}
				views[i].Err = true
				return
			}
			// Boxes and devices alike keep a fleet, as for the janitor, online or seen since its row's activity.
			anyOnline, last := false, f.LastOnline
			for _, n := range ns {
				anyOnline = anyOnline || n.Online
				if n.LastSeen.After(last) {
					last = n.LastSeen
				}
				nv := nodeView{Node: n, Rate: live.Nodes[n.ID], UpMonth: nodeMonth[[2]string{f.ID, n.ID}], SharedMonth: nodeShared[[2]string{f.ID, n.ID}]}
				views[i].Up += nv.Up
				if devices[n.ID] == f.ID {
					views[i].Devices = append(views[i].Devices, nv)
					continue
				}
				views[i].Nodes = append(views[i].Nodes, nv)
				if n.Online {
					views[i].Online++
				}
			}
			// Only from a successful read, like the janitor, which never removes a fleet it could not read.
			if at := last.Add(h.cfg.IdleAfter); h.cfg.IdleAfter > 0 && !anyOnline && at.Before(now.Add(7*24*time.Hour)) {
				views[i].RemoveAt = at
			}
		}()
	}
	wg.Wait()
	nodes, online, deviceCount := 0, 0, 0
	for i, v := range views {
		nodes += len(v.Nodes)
		deviceCount += len(v.Devices)
		online += v.Online
		names := map[string]string{}
		for _, n := range append(append([]nodeView(nil), v.Nodes...), v.Devices...) {
			names[n.ID] = n.Hostname
		}
		views[i].Series = fleetSeries(fleetPoints[v.ID], names, cr, start)
		views[i].Chart = stackedChart(views[i].Series, cr.n, kind)
	}
	box := h.box(ctx, r.URL.Query().Get("box"), views, boxFacts{devices, devErr == nil, names, namesErr == nil}, fleetPoints, cr, start, kind)
	check := h.checkInput(ctx, now, views, live.OK)
	todo := attention(check)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.Execute(w, map[string]any{
		"Status": statusLine(len(views), online, nodes, len(todo)), "Check": todo,
		"Fleets": views, "Nodes": nodes, "DeviceCount": deviceCount, "Online": online, "Now": now,
		"MaxFleets": h.cfg.MaxFleets, "NodesPerFleet": h.cfg.NodesPerFleet, "CSRF": whoOf(r).csrf, "Admin": whoOf(r).role == roleAdmin,
		"Month": monthTotal, "SharedMonth": sharedTotal, "Kind": kind, "UpNow": upNow, "Live": live.OK, "Deleted": deleted, "DeletedShared": deletedShared,
		"Reference": h.cfg.MonthlyReference, "Range": rangeKey, "Box": box,
		"Names": names, "Banned": banned, "Reserved": sharename.Reserved(), "Version": h.cfg.Version,
	}); err != nil && r.Context().Err() == nil {
		log.Printf("admin: render: %v", err)
	}
}

// boxView is the panel of one node (?box=<node id>): only what the relay already holds. It has
// no route, latency or DERP region: the relay does not know them.
type boxView struct {
	nodeView
	Fleet     string
	Kind      string    // "box" or "device"; "" when the device list could not be read
	Added     time.Time // devices only, the last join; zero: unknown
	Name      string    // its shared name, "" for none
	NameKnown bool      // false: the names could not be read
	Metering  bool      // a meter is configured
	Chart     template.HTML
	Series    []chartSeries
}

// boxFacts are the index's reads the panel needs, with whether each succeeded.
type boxFacts struct {
	devices   map[string]string
	devicesOK bool
	names     []store.NameRow
	namesOK   bool
}

// box builds the panel of node id, or nil when no listed node has that id. Its chart is the node's
// share of the fleet points already read, so it follows the page's range and kind.
func (h *handler) box(ctx context.Context, id string, views []fleetView, f boxFacts, fleetPoints map[string][]store.UsagePoint, cr chartRange, start time.Time, kind string) *boxView {
	if id == "" {
		return nil
	}
	var b *boxView
	for _, v := range views {
		for _, n := range append(append([]nodeView(nil), v.Nodes...), v.Devices...) {
			if n.ID == id {
				b = &boxView{nodeView: n, Fleet: v.ID, NameKnown: f.namesOK, Metering: h.deps.Meter != nil}
			}
		}
	}
	if b == nil {
		return nil
	}
	switch {
	case !f.devicesOK:
	case f.devices[b.ID] == b.Fleet:
		b.Kind = "device"
		if at, err := h.deps.Store.DeviceAdded(ctx, b.ID); err == nil {
			b.Added = at
		} else {
			log.Printf("admin: device %s added: %v", b.ID, err)
		}
	default:
		b.Kind = "box"
	}
	for _, nr := range f.names {
		if nr.NodeID == b.ID {
			b.Name = nr.Name
		}
	}
	var own []store.UsagePoint
	for _, p := range fleetPoints[b.Fleet] {
		if p.NodeID == b.ID {
			own = append(own, p)
		}
	}
	b.Series = fleetSeries(own, map[string]string{b.ID: b.Hostname}, cr, start)
	b.Chart = stackedChart(b.Series, cr.n, kind)
	return b
}

func (h *handler) deleteFleet(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), fleets.RemoveTimeout)
	defer cancel()
	f, err := h.deps.Store.Fleet(ctx, r.PathValue("id"))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Printf("admin: get fleet: %v", err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if err == nil {
		if err := h.deps.Remover.Remove(ctx, f); err != nil {
			log.Printf("admin: fleet %s: delete: %v", f.ID, err)
			http.Error(w, "upstream error, retry", http.StatusBadGateway)
			return
		}
		log.Printf("admin: fleet %s deleted", f.ID)
		h.act(r, "fleet_delete", f.ID, "")
	}
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
}

// removeNode only removes a node that belongs to the fleet named in the URL.
func (h *handler) removeNode(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), opTimeout)
	defer cancel()
	f, err := h.deps.Store.Fleet(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.Redirect(w, r, "/admin/", http.StatusSeeOther)
		return
	}
	if err != nil {
		log.Printf("admin: get fleet: %v", err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	ns, err := h.deps.Headscale.ListNodes(ctx, f.HeadscaleUser)
	if err != nil {
		log.Printf("admin: fleet %s: list nodes: %v", f.ID, err)
		http.Error(w, "upstream error, retry", http.StatusBadGateway)
		return
	}
	for _, n := range ns {
		if n.ID == r.PathValue("node") {
			if err := h.deps.Headscale.DeleteNodeByID(ctx, n.ID); err != nil {
				log.Printf("admin: fleet %s: remove node: %v", f.ID, err)
				http.Error(w, "upstream error, retry", http.StatusBadGateway)
				return
			}
			// Recorded now: the node is gone from Headscale even if a store row below fails.
			h.act(r, "node_remove", n.Hostname, "fleet "+f.ID)
			// A box has no device row and a device no box key: each delete is a no-op for the other.
			// Dropping the key now (its name cascades to quarantine) closes the tunnel at the next revalidation.
			for _, del := range []func(context.Context, string) error{h.deps.Store.DeleteDevice, h.deps.Store.DeleteBoxKey} {
				if err := del(ctx, n.ID); err != nil {
					log.Printf("admin: fleet %s: delete store rows of %s: %v", f.ID, n.ID, err)
					http.Error(w, "store error", http.StatusInternalServerError)
					return
				}
			}
			log.Printf("admin: fleet %s: node %s removed", f.ID, n.Hostname)
		}
	}
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
}

// ban adds a name to the forbidden list and frees it from its holder: its box's tunnel closes at
// the next revalidation. The name comes from the form (add) or from the path (revoke).
func (h *handler) ban(w http.ResponseWriter, r *http.Request) {
	name, action := r.PathValue("name"), "name_revoke"
	if name == "" {
		name, action = r.PostFormValue("name"), "name_forbid"
	}
	if sharename.ValidLabel(name) != nil {
		http.Error(w, "invalid name", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), opTimeout)
	defer cancel()
	if err := h.deps.Store.BanName(ctx, name, h.deps.Now()); err != nil {
		log.Printf("admin: ban %s: %v", name, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	log.Printf("admin: name %s forbidden", name)
	h.act(r, action, name, "")
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
}

func (h *handler) unban(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), opTimeout)
	defer cancel()
	name := r.PathValue("name")
	if sharename.ValidLabel(name) != nil {
		http.Error(w, "invalid name", http.StatusBadRequest)
		return
	}
	// Not found: a double click or the auto-reload raced the click; the name is gone, as asked.
	if err := h.deps.Store.UnbanName(ctx, name); err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Printf("admin: unban %s: %v", name, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	h.act(r, "name_allow", name, "")
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
}
