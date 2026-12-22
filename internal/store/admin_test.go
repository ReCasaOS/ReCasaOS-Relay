package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAdminTokens(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "relay.db"))
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	id, err := s.AddAdminToken(ctx, AdminToken{Name: "ops", Hash: "h1", Role: "reader", Created: now, Expires: now.Add(7 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	// An active name cannot be given twice: the activity list names the operator by it.
	if _, err := s.AddAdminToken(ctx, AdminToken{Name: "ops", Hash: "h2", Role: "admin", Created: now}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate active name: %v", err)
	}
	ts, err := s.AdminTokens(ctx)
	if err != nil || len(ts) != 1 {
		t.Fatalf("%v %+v", err, ts)
	}
	if got := ts[0]; got.ID != id || got.Name != "ops" || got.Hash != "h1" || got.Role != "reader" || !got.Created.Equal(now) ||
		!got.Expires.Equal(now.Add(7*24*time.Hour)) || !got.LastUsed.IsZero() {
		t.Fatalf("%+v", got)
	}

	// last_used: written at most once a minute.
	for _, at := range []time.Time{now.Add(time.Second), now.Add(30 * time.Second), now.Add(90 * time.Second)} {
		if err := s.TouchAdminToken(ctx, id, at); err != nil {
			t.Fatal(err)
		}
	}
	ts, _ = s.AdminTokens(ctx)
	if !ts[0].LastUsed.Equal(now.Add(90 * time.Second)) {
		t.Fatalf("last used %v", ts[0].LastUsed)
	}
	if err := s.TouchAdminToken(ctx, id, now.Add(100*time.Second)); err != nil {
		t.Fatal(err)
	}
	if ts, _ = s.AdminTokens(ctx); !ts[0].LastUsed.Equal(now.Add(90 * time.Second)) {
		t.Fatalf("rewritten within the minute: %v", ts[0].LastUsed)
	}

	if err := s.RevokeAdminToken(ctx, id, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeAdminToken(ctx, id, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second revoke: %v", err)
	}
	if ts, _ = s.AdminTokens(ctx); len(ts) != 0 {
		t.Fatalf("revoked token listed: %+v", ts)
	}
	// A revoked name is free again.
	if _, err := s.AddAdminToken(ctx, AdminToken{Name: "ops", Hash: "h3", Role: "admin", Created: now}); err != nil {
		t.Fatal(err)
	}
}

func TestAdminActions(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "relay.db"))
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	for i, a := range []AdminAction{
		{At: now.Add(-91 * 24 * time.Hour), Token: "env", IP: "192.0.2.1", Action: "fleet_delete", Target: "old"},
		{At: now.Add(-89 * 24 * time.Hour), Token: "ops", IP: "192.0.2.2", Action: "name_forbid", Target: "kept"},
		{At: now, Token: "env", IP: "192.0.2.3", Action: "fleet_delete", Target: "new", Detail: "d"},
	} {
		if err := s.AddAdminAction(ctx, a); err != nil {
			t.Fatal(i, err)
		}
	}
	all, err := s.AdminActions(ctx, "", 10)
	if err != nil || len(all) != 3 || all[0].Target != "new" || all[0].Detail != "d" || all[0].IP != "192.0.2.3" || !all[0].At.Equal(now) {
		t.Fatalf("%v %+v", err, all)
	}
	if one, _ := s.AdminActions(ctx, "", 1); len(one) != 1 {
		t.Fatalf("limit: %d", len(one))
	}
	if del, _ := s.AdminActions(ctx, "fleet_delete", 10); len(del) != 2 {
		t.Fatalf("filter: %+v", del)
	}
	// Kept 90 days, purged by the existing retention.
	if err := s.PruneProtection(ctx, now); err != nil {
		t.Fatal(err)
	}
	all, _ = s.AdminActions(ctx, "", 10)
	if len(all) != 2 || all[1].Target != "kept" {
		t.Fatalf("after prune: %+v", all)
	}
}
