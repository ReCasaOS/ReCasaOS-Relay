package store

import (
	"context"
	"fmt"
	"time"
)

// adminSchema is run after schema by Open. Times are UnixNano, 0 = none.
const adminSchema = `
CREATE TABLE IF NOT EXISTS admin_tokens (
	id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, role TEXT NOT NULL,
	created INTEGER NOT NULL, expires INTEGER NOT NULL, last_used INTEGER NOT NULL, revoked INTEGER NOT NULL
);
-- A name is the operator's identity in admin_actions: one active token per name.
CREATE UNIQUE INDEX IF NOT EXISTS admin_tokens_name ON admin_tokens(name) WHERE revoked = 0;
CREATE TABLE IF NOT EXISTS admin_actions (
	id INTEGER PRIMARY KEY, at INTEGER NOT NULL, token TEXT NOT NULL, ip TEXT NOT NULL,
	action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS admin_actions_at ON admin_actions(at);`

// AdminActionsKeep is how long the admin activity list is kept.
const AdminActionsKeep = 90 * 24 * time.Hour

// AdminToken is a named access to /admin. Hash is the hex SHA-256 of the token; the token itself is never stored.
type AdminToken struct {
	ID                         int64
	Name, Hash, Role           string
	Created, Expires, LastUsed time.Time // Expires zero: never
}

// AdminAction is one operator action in /admin: who (the token's name, "env" for ADMIN_TOKEN), from where, what.
type AdminAction struct {
	ID                                int64
	At                                time.Time
	Token, IP, Action, Target, Detail string
}

func nz(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromNZ(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

func (s *sqlStore) AddAdminToken(ctx context.Context, t AdminToken) (int64, error) {
	return s.insertID(ctx, "add admin token",
		`INSERT INTO admin_tokens (name, hash, role, created, expires, last_used, revoked) VALUES (?, ?, ?, ?, ?, 0, 0)`,
		t.Name, t.Hash, t.Role, nz(t.Created), nz(t.Expires))
}

func (s *sqlStore) AdminTokens(ctx context.Context) ([]AdminToken, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, hash, role, created, expires, last_used FROM admin_tokens WHERE revoked = 0 ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("store: admin tokens: %w", err)
	}
	defer rows.Close()
	var out []AdminToken
	for rows.Next() {
		var t AdminToken
		var created, expires, used int64
		if err := rows.Scan(&t.ID, &t.Name, &t.Hash, &t.Role, &created, &expires, &used); err != nil {
			return nil, fmt.Errorf("store: admin tokens: %w", err)
		}
		t.Created, t.Expires, t.LastUsed = fromNZ(created), fromNZ(expires), fromNZ(used)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *sqlStore) RevokeAdminToken(ctx context.Context, id int64, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE admin_tokens SET revoked = ? WHERE id = ? AND revoked = 0`, max(nz(at), 1), id)
	if err != nil {
		return fmt.Errorf("store: revoke admin token: %w", err)
	}
	return requireRow(res, ErrNotFound)
}

// TouchAdminToken writes last_used unless it was written less than a minute before at: the page reloads every 15 s.
func (s *sqlStore) TouchAdminToken(ctx context.Context, id int64, at time.Time) error {
	return s.exec(ctx, "touch admin token", `UPDATE admin_tokens SET last_used = ? WHERE id = ? AND last_used <= ?`,
		nz(at), id, at.Add(-time.Minute).UnixNano())
}

func (s *sqlStore) AddAdminAction(ctx context.Context, a AdminAction) error {
	return s.exec(ctx, "add admin action",
		`INSERT INTO admin_actions (at, token, ip, action, target, detail) VALUES (?, ?, ?, ?, ?, ?)`,
		nz(a.At), a.Token, a.IP, a.Action, a.Target, a.Detail)
}

func (s *sqlStore) AdminActions(ctx context.Context, action string, limit int) ([]AdminAction, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, at, token, ip, action, target, detail FROM admin_actions WHERE ? = '' OR action = ? ORDER BY at DESC, id DESC LIMIT ?`,
		action, action, limit)
	if err != nil {
		return nil, fmt.Errorf("store: admin actions: %w", err)
	}
	defer rows.Close()
	var out []AdminAction
	for rows.Next() {
		var a AdminAction
		var at int64
		if err := rows.Scan(&a.ID, &at, &a.Token, &a.IP, &a.Action, &a.Target, &a.Detail); err != nil {
			return nil, fmt.Errorf("store: admin actions: %w", err)
		}
		a.At = fromNZ(at)
		out = append(out, a)
	}
	return out, rows.Err()
}
