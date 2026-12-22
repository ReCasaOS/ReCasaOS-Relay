package admin

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"html/template"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ReCasaOS/recasaos-relay/internal/store"
)

//go:embed access.html
var accessHTML string

// accessPage shares page.html's "css" block.
var accessPage = template.Must(template.Must(page.Clone()).New("access").Parse(accessHTML))

// tokenDays are the lifetimes a token may be given; 0: no end.
var tokenDays = []int{7, 30, 90, 365, 0}

// activityActions are the actions act records, in the order of the filter.
var activityActions = []string{
	"fleet_delete", "node_remove", "name_forbid", "name_allow", "name_revoke",
	"feed_admin", "manual_add", "manual_del", "allow_add", "allow_del", "autoban_set", "ban_lift", "suspend", "resume",
	"token_create", "token_revoke",
}

// activityShown bounds the list: the filter narrows it.
const activityShown = 200

type tokenView struct {
	store.AdminToken
	Expired, Mine bool
}

func (h *handler) access(w http.ResponseWriter, r *http.Request) {
	h.renderAccess(w, r, nil)
}

// renderAccess shows the page; created, when set, is the token just made, shown this once.
func (h *handler) renderAccess(w http.ResponseWriter, r *http.Request, created map[string]string) {
	ctx, cancel := writeCtx(r)
	defer cancel()
	now := h.deps.Now()
	// A token just made is shown even if the lists cannot be read: it is never shown again.
	fail := func(what string, err error) bool {
		if created == nil {
			h.storeError(w, what, err)
			return true
		}
		log.Printf("admin: %s: %v", what, err)
		return false
	}
	ts, err := h.deps.Store.AdminTokens(ctx)
	if err != nil && fail("admin tokens", err) {
		return
	}
	views := make([]tokenView, len(ts))
	for i, t := range ts {
		views[i] = tokenView{t, !t.Expires.IsZero() && !now.Before(t.Expires), t.ID == whoOf(r).id}
	}
	action := r.URL.Query().Get("action")
	if !slices.Contains(activityActions, action) {
		action = ""
	}
	acts, err := h.deps.Store.AdminActions(ctx, action, activityShown)
	if err != nil && fail("admin actions", err) {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := accessPage.Execute(w, map[string]any{
		"Now": now, "CSRF": whoOf(r).csrf, "Admin": true, "Version": h.cfg.Version, "Me": whoOf(r).name,
		"Tokens": views, "Days": tokenDays, "Created": created,
		"Actions": acts, "Action": action, "ActionNames": activityActions, "Shown": activityShown,
	}); err != nil {
		log.Printf("admin: render access: %v", err)
	}
}

// createToken makes a token and shows it in this reply only: never in a redirect, whose URL the
// front journal would keep. Only its SHA-256 is stored.
func (h *handler) createToken(w http.ResponseWriter, r *http.Request) {
	name, role := strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("role")
	// Printable only: an invisible character would let "env\u200b" pass for ADMIN_TOKEN in the activity list.
	if n := utf8.RuneCountInString(name); n < 1 || n > 64 || strings.EqualFold(name, "env") || strings.IndexFunc(name, func(c rune) bool { return !unicode.IsPrint(c) }) >= 0 {
		http.Error(w, "name: 1 to 64 printable characters, not env (the name of ADMIN_TOKEN in the activity list)", http.StatusBadRequest)
		return
	}
	if role != roleAdmin && role != roleReader {
		http.Error(w, "role: admin or reader", http.StatusBadRequest)
		return
	}
	days, err := strconv.Atoi(r.PostFormValue("days"))
	if err != nil || !slices.Contains(tokenDays, days) {
		http.Error(w, "days: 7, 30, 90, 365 or 0 (no end)", http.StatusBadRequest)
		return
	}
	var b [32]byte
	rand.Read(b[:]) // never fails (crypto/rand, Go 1.24+)
	tok := hex.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(tok))
	t := store.AdminToken{Name: name, Hash: hex.EncodeToString(sum[:]), Role: role, Created: h.deps.Now()}
	detail := role + ", never expires"
	if days > 0 {
		t.Expires = t.Created.Add(time.Duration(days) * 24 * time.Hour)
		detail = role + ", expires in " + strconv.Itoa(days) + " d"
	}
	ctx, cancel := writeCtx(r)
	defer cancel()
	if _, err := h.deps.Store.AddAdminToken(ctx, t); errors.Is(err, store.ErrExists) {
		http.Error(w, "an active token already has this name", http.StatusBadRequest)
		return
	} else if err != nil {
		h.storeError(w, "add admin token", err)
		return
	}
	h.act(r, "token_create", name, detail)
	h.renderAccess(w, r, map[string]string{"Name": name, "Token": tok})
}

// revokeToken revokes a named token; ADMIN_TOKEN is not listed, only the .env file changes it.
func (h *handler) revokeToken(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if id == whoOf(r).id {
		http.Error(w, "this is the token you are signed in with: revoke it from another one", http.StatusBadRequest)
		return
	}
	ctx, cancel := writeCtx(r)
	defer cancel()
	name := "id " + strconv.FormatInt(id, 10)
	if ts, err := h.deps.Store.AdminTokens(ctx); err == nil {
		for _, t := range ts {
			if t.ID == id {
				name = t.Name
			}
		}
	}
	switch err := h.deps.Store.RevokeAdminToken(ctx, id, h.deps.Now()); {
	case errors.Is(err, store.ErrNotFound): // a second click: it is revoked, as asked
	case err != nil:
		h.storeError(w, "revoke admin token", err)
		return
	default:
		h.act(r, "token_revoke", name, "")
	}
	http.Redirect(w, r, "/admin/access#tokens", http.StatusSeeOther)
}
