package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ReCasaOS/recasaos-relay/internal/journal"
	"github.com/ReCasaOS/recasaos-relay/internal/store"
)

// mint creates a token from /admin/access with ADMIN_TOKEN and returns it, read from the reply.
func mint(t *testing.T, e env, name, role, days string) string {
	t.Helper()
	w := e.do("POST", "/admin/access/tokens", token, form(e, "name", name, "role", role, "days", days))
	if w.Code != 200 {
		t.Fatalf("create %s: %d %s", name, w.Code, w.Body.String())
	}
	body := w.Body.String()
	i := strings.Index(body, `id="new-token">`)
	if i < 0 {
		t.Fatalf("create %s: no token shown", name)
	}
	i += len(`id="new-token">`)
	return body[i : i+strings.Index(body[i:], "<")]
}

// csrfOf is the CSRF value of pass: derived from the token presented, as for ADMIN_TOKEN.
func csrfOf(t *testing.T, e env, pass string) url.Values {
	t.Helper()
	sum := sha256.Sum256([]byte("csrf:" + pass))
	return url.Values{"csrf": {hex.EncodeToString(sum[:])}}
}

func TestTokenShownOnceStoredHashed(t *testing.T) {
	e := setup(t)
	tok := mint(t, e, "ops", "admin", "30")
	if len(tok) < MinTokenLen {
		t.Fatalf("token %q", tok)
	}
	if body := e.do("GET", "/admin/access", token, nil).Body.String(); strings.Contains(body, tok) || !strings.Contains(body, "ops") {
		t.Fatal("the list shows the token again, or not its name")
	}
	ts, err := e.st.AdminTokens(context.Background())
	if err != nil || len(ts) != 1 {
		t.Fatalf("%v %+v", err, ts)
	}
	sum := sha256.Sum256([]byte(tok))
	if ts[0].Hash != hex.EncodeToString(sum[:]) || ts[0].Role != "admin" || !ts[0].Expires.Equal(t0.Add(30*24*time.Hour)) {
		t.Fatalf("%+v", ts[0])
	}
	if w := e.do("GET", "/admin/", tok, nil); w.Code != 200 {
		t.Fatalf("new token refused: %d", w.Code)
	}
	// Signing in writes last_used.
	if ts, _ = e.st.AdminTokens(context.Background()); !ts[0].LastUsed.Equal(t0) {
		t.Fatalf("last used %v", ts[0].LastUsed)
	}
}

func TestTokenNeverExpires(t *testing.T) {
	e := setup(t)
	mint(t, e, "forever", "reader", "0")
	if ts, _ := e.st.AdminTokens(context.Background()); !ts[0].Expires.IsZero() {
		t.Fatalf("%+v", ts[0])
	}
}

func TestTokenFormChecks(t *testing.T) {
	e := setup(t)
	mint(t, e, "ops", "admin", "7")
	for _, f := range [][]string{
		{"name", "", "role", "admin", "days", "7"},
		{"name", "env", "role", "admin", "days", "7"}, // the name of ADMIN_TOKEN in the activity list
		{"name", "ops", "role", "admin", "days", "7"}, // already active
		{"name", "x", "role", "root", "days", "7"},    // unknown role
		{"name", "x", "role", "admin", "days", "12"},  // not one of the durations
		{"name", strings.Repeat("n", 65), "role", "admin", "days", "7"},
		{"name", "env\u200b", "role", "admin", "days", "7"}, // passes for env once shown
	} {
		if w := e.do("POST", "/admin/access/tokens", token, form(e, f...)); w.Code != 400 {
			t.Errorf("%v: %d", f, w.Code)
		}
	}
}

func TestExpiredAndRevokedTokensRefused(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	add := func(name, tok string, expires time.Time) int64 {
		sum := sha256.Sum256([]byte(tok))
		id, err := e.st.AddAdminToken(ctx, store.AdminToken{Name: name, Hash: hex.EncodeToString(sum[:]), Role: "admin", Created: t0.Add(-time.Hour), Expires: expires})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	add("old", "expired-token-0123456789abcdef", t0)
	id := add("gone", "revoked-token-0123456789abcdef", time.Time{})
	if err := e.st.RevokeAdminToken(ctx, id, t0); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{"expired-token-0123456789abcdef", "revoked-token-0123456789abcdef"} {
		if w := e.do("GET", "/admin/", tok, nil); w.Code != 401 {
			t.Errorf("%s: %d", tok, w.Code)
		}
	}
}

func TestRevokeToken(t *testing.T) {
	e := setup(t)
	tok := mint(t, e, "ops", "admin", "7")
	ts, _ := e.st.AdminTokens(context.Background())
	path := "/admin/access/tokens/" + itoa(ts[0].ID) + "/revoke"
	// Not the token one is signed in with.
	if w := e.do("POST", path, tok, csrfOf(t, e, tok)); w.Code != 400 {
		t.Fatalf("self revoke: %d", w.Code)
	}
	if w := e.do("POST", path, token, csrf(e)); w.Code != 303 {
		t.Fatalf("revoke: %d", w.Code)
	}
	if w := e.do("GET", "/admin/", tok, nil); w.Code != 401 {
		t.Fatalf("revoked token: %d", w.Code)
	}
	if w := e.do("POST", path, token, csrf(e)); w.Code != 303 { // a second click
		t.Fatalf("second revoke: %d", w.Code)
	}
}

func TestCSRFOfAnotherToken(t *testing.T) {
	e := setup(t)
	tok := mint(t, e, "ops", "admin", "7")
	if w := e.do("POST", "/admin/fleets/aaaa/delete", tok, csrf(e)); w.Code != 400 {
		t.Fatalf("env csrf with a named token: %d", w.Code)
	}
	if w := e.do("POST", "/admin/protection/allow", tok, form(e, "value", "198.51.100.0/24")); w.Code != 403 {
		t.Fatalf("env csrf on protection: %d", w.Code)
	}
	if w := e.do("POST", "/admin/fleets/aaaa/delete", token, csrfOf(t, e, tok)); w.Code != 400 {
		t.Fatalf("named csrf with env: %d", w.Code)
	}
	if _, err := e.st.Fleet(context.Background(), "aaaa"); err != nil {
		t.Fatal("fleet deleted with another token's csrf")
	}
	if w := e.do("POST", "/admin/fleets/aaaa/delete", tok, csrfOf(t, e, tok)); w.Code != 303 {
		t.Fatalf("own csrf: %d", w.Code)
	}
}

// Every POST route of the handler, with a valid path.
var postRoutes = []string{
	"/admin/fleets/aaaa/delete",
	"/admin/fleets/aaaa/nodes/1/remove",
	"/admin/share/banned",
	"/admin/share/names/foo/revoke",
	"/admin/share/banned/foo/delete",
	"/admin/protection/feeds",
	"/admin/protection/feeds/presets/x",
	"/admin/protection/feeds/1",
	"/admin/protection/feeds/1/toggle",
	"/admin/protection/manual",
	"/admin/protection/manual/1/delete",
	"/admin/protection/autoban",
	"/admin/protection/allow",
	"/admin/protection/allow/1/delete",
	"/admin/protection/community/lift",
	"/admin/protection/community/allow",
	"/admin/protection/asn/64500/ban",
	"/admin/protection/names/foo/suspend",
	"/admin/access/tokens",
	"/admin/access/tokens/1/revoke",
}

func TestReaderCannotWrite(t *testing.T) {
	e := setup(t)
	rd := mint(t, e, "watcher", "reader", "7")
	c := csrfOf(t, e, rd) // the reader's own, valid CSRF: only the role refuses
	c.Set("name", "foo")
	c.Set("value", "198.51.100.0/24")
	for _, p := range postRoutes {
		if w := e.do("POST", p, rd, c); w.Code != 403 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if _, err := e.st.Fleet(context.Background(), "aaaa"); err != nil {
		t.Fatal("a reader deleted a fleet")
	}
	if b, _ := e.st.BannedNames(context.Background()); len(b) != 0 {
		t.Fatal("a reader forbade a name")
	}
	if a, _ := e.st.AllowList(context.Background()); len(a) != 0 {
		t.Fatal("a reader allowed an address")
	}
	if w := e.do("GET", "/admin/access", rd, nil); w.Code != 403 {
		t.Fatalf("reader on access: %d", w.Code)
	}
}

func TestReaderSeesPagesWithoutForms(t *testing.T) {
	e := setup(t).withJournal(t, journalFixture(t))
	claim(t, e, "aaaa", e.nodeID(t, "f-aaaa", "b-one"), "foo")
	if err := e.st.BanName(context.Background(), "bar", t0); err != nil {
		t.Fatal(err)
	}
	rd := mint(t, e, "watcher", "reader", "7")
	for _, p := range []string{"/admin/", "/admin/protection", "/admin/journal"} {
		w := e.do("GET", p, rd, nil)
		body := w.Body.String()
		if w.Code != 200 {
			t.Fatalf("%s: %d", p, w.Code)
		}
		if strings.Contains(body, `method="post"`) || strings.Contains(body, "<button>") || strings.Contains(body, `href="/admin/access"`) {
			t.Errorf("%s: a reader gets a form, a button or the access link", p)
		}
		// The admin gets them on the same page.
		if p != "/admin/journal" && !strings.Contains(e.do("GET", p, token, nil).Body.String(), `method="post"`) {
			t.Errorf("%s: no form for the admin", p)
		}
		if !strings.Contains(e.do("GET", p, token, nil).Body.String(), `href="/admin/access"`) {
			t.Errorf("%s: no access link for the admin", p)
		}
	}
	if !strings.Contains(e.do("GET", "/admin/", rd, nil).Body.String(), "foo") {
		t.Error("a reader does not see the shared names")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// A live journal ends at its next heartbeat once its token is revoked.
func TestStreamEndsOnRevoke(t *testing.T) {
	defer func(d time.Duration) { streamHeartbeat = d }(streamHeartbeat)
	streamHeartbeat = 50 * time.Millisecond
	e := setup(t).withJournal(t, &journal.Reader{Dirs: []string{t.TempDir()}})
	rd := mint(t, e, "watcher", "reader", "7")
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close)
	req, _ := http.NewRequest("GET", srv.URL+"/admin/journal/stream", nil)
	req.SetBasicAuth("x", rd)
	resp, err := srv.Client().Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", err, resp)
	}
	defer resp.Body.Close()
	ended := make(chan struct{})
	go func() { io.Copy(io.Discard, resp.Body); close(ended) }()
	select {
	case <-ended:
		t.Fatal("stream ended before the revocation")
	case <-time.After(200 * time.Millisecond):
	}
	ts, _ := e.st.AdminTokens(context.Background())
	if err := e.st.RevokeAdminToken(context.Background(), ts[0].ID, t0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived its token")
	}
}

type failingLists struct{ store.Store }

func (failingLists) AdminActions(context.Context, string, int) ([]store.AdminAction, error) {
	return nil, errors.New("disk I/O error")
}

// The reply to a creation still shows the token when the lists cannot be read.
func TestTokenShownWhenListsFail(t *testing.T) {
	e := setup(t)
	e = e.withDeps(t, func(d *Deps) { d.Store = failingLists{e.st} })
	if tok := mint(t, e, "ops", "admin", "7"); len(tok) < MinTokenLen {
		t.Fatalf("token %q", tok)
	}
	if w := e.do("GET", "/admin/access", token, nil); w.Code != 500 {
		t.Fatalf("plain load with a failing store: %d", w.Code)
	}
}

type failingTokens struct{ store.Store }

func (failingTokens) AdminTokens(context.Context) ([]store.AdminToken, error) {
	return nil, errors.New("disk I/O error")
}

// While the token table cannot be read, a wrong password still counts against the limit, and a
// full limiter still refuses a new address; ADMIN_TOKEN needs no read and still opens the pages.
func TestStoreErrorCountsAsFailure(t *testing.T) {
	e := setup(t)
	h, err := New(Config{Token: token, ClientHeader: "X-Client-IP"}, Deps{Store: failingTokens{e.st}, Headscale: e.hs, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	get := func(ip, pass string) int {
		r := httptest.NewRequest("GET", "/admin/journal", nil)
		r.Header.Set("X-Client-IP", ip)
		r.SetBasicAuth("admin", pass)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := get("192.0.2.9", token); c != 200 {
		t.Fatalf("ADMIN_TOKEN with the store failing: %d", c)
	}
	for i := 0; i < requestsPerHour; i++ {
		if c := get("192.0.2.1", "wrong"); c != 500 {
			t.Fatalf("attempt %d: %d, want 500", i, c)
		}
	}
	if c := get("192.0.2.1", "wrong"); c != 429 {
		t.Fatalf("past the limit: %d, want 429", c)
	}
	for i := 0; i < 100_000; i++ { // the limiter's key cap (ratelimit.defaultMaxKeys)
		get("10."+strconv.Itoa(i>>16)+"."+strconv.Itoa(i>>8&255)+"."+strconv.Itoa(i&255), "wrong")
	}
	if c := get("198.51.100.1", "wrong"); c != 429 {
		t.Fatalf("new address with a full limiter: %d, want 429", c)
	}
}
