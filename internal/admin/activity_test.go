package admin

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ReCasaOS/recasaos-relay/internal/autoban"
	"github.com/ReCasaOS/recasaos-relay/internal/journal/journaltest"
	"github.com/ReCasaOS/recasaos-relay/internal/store"
)

// Every write of /admin is recorded once, under the name of the token that made it and the operator's address.
func TestActivityRecordsEveryAction(t *testing.T) {
	jw, read := journaltest.New(t, "enrolment")
	e := setup(t).withDeps(t, func(d *Deps) {
		d.Journal = jw
		d.AutoBan = &fakeAutoBan{cfg: autoban.Config{Traps: 3, NotFound: 20, Names: 10, Window: 10 * time.Minute}}
	})
	ctx := context.Background()
	alice := mint(t, e, "alice", "admin", "7")
	c := csrfOf(t, e, alice)
	post := func(path string, kv ...string) {
		t.Helper()
		f := url.Values{"csrf": c["csrf"]}
		for i := 0; i+1 < len(kv); i += 2 {
			f.Set(kv[i], kv[i+1])
		}
		if w := e.do("POST", path, alice, f); w.Code != 303 && w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	claim(t, e, "aaaa", e.nodeID(t, "f-aaaa", "b-one"), "foo")
	openBan(t, e, "203.0.113.7/32", "address", 1, t0.Add(time.Hour))

	post("/admin/protection/feeds", "name", "Mine", "url", "https://lists.example.net/x", "format", "text", "every_s", "3600")
	post("/admin/protection/manual", "kind", "address", "value", "203.0.113.9", "hours", "0")
	ms, _ := e.st.ManualBans(ctx, t0)
	post("/admin/protection/manual/" + itoa(ms[0].ID) + "/delete")
	post("/admin/protection/allow", "value", "198.51.100.0/24")
	as, _ := e.st.AllowList(ctx)
	post("/admin/protection/allow/" + itoa(as[0].ID) + "/delete")
	post("/admin/protection/autoban", "traps", "4", "notfound", "20", "names", "10", "minutes", "10")
	post("/admin/protection/community/lift", "key", "203.0.113.7/32")
	post("/admin/protection/names/foo/suspend")
	post("/admin/protection/names/foo/resume")
	post("/admin/share/banned", "name", "bar")
	post("/admin/share/banned/bar/delete")
	post("/admin/share/names/foo/revoke")
	post("/admin/fleets/bbbb/nodes/" + e.nodeID(t, "f-bbbb", "b-two") + "/remove")
	post("/admin/fleets/aaaa/delete")
	post("/admin/access/tokens", "name", "bob", "role", "reader", "days", "30")
	ts, _ := e.st.AdminTokens(ctx)
	post("/admin/access/tokens/" + itoa(ts[len(ts)-1].ID) + "/revoke")

	want := map[string][2]string{ // action: target, detail
		"feed_admin":   {"Mine", "add"},
		"manual_add":   {"address 203.0.113.9/32", ""},
		"manual_del":   {"address 203.0.113.9/32", ""},
		"allow_add":    {"198.51.100.0/24", ""},
		"allow_del":    {"198.51.100.0/24", ""},
		"autoban_set":  {"", "traps 4 · 404s 20 · names 10 · 10 min"},
		"ban_lift":     {"203.0.113.7/32", ""},
		"suspend":      {"foo", ""},
		"resume":       {"foo", ""},
		"name_forbid":  {"bar", ""},
		"name_allow":   {"bar", ""},
		"name_revoke":  {"foo", ""},
		"node_remove":  {"b-two", "fleet bbbb"},
		"fleet_delete": {"aaaa", ""},
		"token_create": {"bob", "reader, expires in 30 d"},
		"token_revoke": {"bob", ""},
	}
	acts, err := e.st.AdminActions(ctx, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, a := range acts {
		if a.Action == "token_create" && a.Target == "alice" { // made with ADMIN_TOKEN by mint
			if a.Token != "env" {
				t.Errorf("alice's creation: %+v", a)
			}
			continue
		}
		seen[a.Action]++
		w, ok := want[a.Action]
		if !ok {
			t.Errorf("unexpected action %+v", a)
			continue
		}
		if a.Token != "alice" || a.IP != "192.0.2.1" || a.Target != w[0] || a.Detail != w[1] || !a.At.Equal(t0) {
			t.Errorf("%s: %+v", a.Action, a)
		}
	}
	for ac := range want {
		if seen[ac] != 1 {
			t.Errorf("%s recorded %d times", ac, seen[ac])
		}
	}
	// The journal keeps its lines as before: the protection events, never the operator's address.
	var n int
	for _, l := range read() {
		if l.IP == "192.0.2.1" {
			t.Errorf("operator address in the journal: %+v", l)
		}
		if l.Event == "allow_add" && l.IP == "198.51.100.0/24" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("allow_add journal lines: %d", n)
	}
}

// An action that changed nothing is not recorded.
func TestActivitySkipsNoOps(t *testing.T) {
	e := setup(t)
	e.do("POST", "/admin/fleets/zzzz/delete", token, csrf(e))           // no such fleet
	e.do("POST", "/admin/fleets/aaaa/nodes/999/remove", token, csrf(e)) // no such node
	if acts, _ := e.st.AdminActions(context.Background(), "", 10); len(acts) != 0 {
		t.Fatalf("%+v", acts)
	}
}

func TestActivityList(t *testing.T) {
	e := setup(t)
	for _, a := range []store.AdminAction{
		{At: t0.Add(-time.Hour), Token: "env", IP: "192.0.2.7", Action: "name_forbid", Target: "spam"},
		{At: t0, Token: "ops", IP: "192.0.2.8", Action: "fleet_delete", Target: "cafe"},
	} {
		if err := e.st.AddAdminAction(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	all := get(t, e, "/admin/access")
	for _, want := range []string{`data-action="name_forbid"`, `data-action="fleet_delete"`, "192.0.2.8", "ops", "cafe"} {
		if !strings.Contains(all, want) {
			t.Errorf("list lacks %q", want)
		}
	}
	one := get(t, e, "/admin/access?action=fleet_delete")
	if !strings.Contains(one, `data-action="fleet_delete"`) || strings.Contains(one, `data-action="name_forbid"`) {
		t.Error("the filter does not keep only the action asked")
	}
	if !strings.Contains(one, `<option value="fleet_delete" selected>`) {
		t.Error("the filter does not show the action asked")
	}
}
