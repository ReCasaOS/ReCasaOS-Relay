package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ReCasaOS/recasaos-relay/internal/auth"
	"github.com/ReCasaOS/recasaos-relay/internal/store"
)

func (d delEnv) rotate(bearer, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/fleets/"+d.id+"/secret", strings.NewReader(body))
	r.RemoteAddr = ip1
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	d.h.ServeHTTP(rec, r)
	return rec
}

func newSecret(t *testing.T) string {
	t.Helper()
	s, _, err := auth.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRotateSecret(t *testing.T) {
	d := setupDel(t, nil)
	next := newSecret(t)
	body := `{"secret":"` + next + `"}`

	wantStatus(t, d.rotate(d.secret, body), http.StatusNoContent, "")
	// The old secret opens nothing any more, the new one does.
	if rec := d.do(http.MethodGet, "/v1/fleets/"+d.id, d.secret, ip1); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old secret after rotation: %d", rec.Code)
	}
	if rec := d.do(http.MethodGet, "/v1/fleets/"+d.id, next, ip1); rec.Code != http.StatusOK {
		t.Fatalf("new secret after rotation: %d", rec.Code)
	}
	// A caller whose answer was lost: the old secret fails, the same call with the new one is 204.
	wantStatus(t, d.rotate(d.secret, body), http.StatusUnauthorized, `{"error":"unauthorized"}`)
	wantStatus(t, d.rotate(next, body), http.StatusNoContent, "")
	if rec := d.do(http.MethodGet, "/v1/fleets/"+d.id, next, ip1); rec.Code != http.StatusOK {
		t.Fatalf("new secret after the retry: %d", rec.Code)
	}
}

func TestRotateSecretRefusals(t *testing.T) {
	d := setupDel(t, nil)
	good := `{"secret":"` + newSecret(t) + `"}`
	wantStatus(t, d.rotate("", good), http.StatusUnauthorized, `{"error":"unauthorized"}`)
	wantStatus(t, d.rotate(newSecret(t), good), http.StatusUnauthorized, `{"error":"unauthorized"}`)
	for _, body := range []string{
		``, `{}`, `not json`, `{"secret":""}`,
		`{"secret":"` + strings.Repeat("a", 63) + `"}`,
		`{"secret":"` + strings.Repeat("a", 65) + `"}`,
		`{"secret":"` + strings.Repeat("A", 64) + `"}`, // upper case: not the form NewSecret makes
		`{"secret":"` + strings.Repeat("g", 64) + `"}`,
	} {
		wantStatus(t, d.rotate(d.secret, body), http.StatusBadRequest, `{"error":"secret: 64 lowercase hex digits"}`)
	}
	if rec := d.rotate(d.secret, `{"secret":"`+strings.Repeat("a", 2000)+`"}`); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("huge body: %d", rec.Code)
	}
	// Nothing above changed the secret.
	if rec := d.do(http.MethodGet, "/v1/fleets/"+d.id, d.secret, ip1); rec.Code != http.StatusOK {
		t.Fatalf("secret changed by a refused call: %d", rec.Code)
	}
	// Another fleet's secret does not open this one.
	other := addFleet(t, d.st, "fleet0002")
	wantStatus(t, d.rotate(other, good), http.StatusUnauthorized, `{"error":"unauthorized"}`)
}

func TestRotateSecretUnknownFleet(t *testing.T) {
	d := setupDel(t, nil)
	d.id = "nosuchfleet"
	wantStatus(t, d.rotate(d.secret, `{"secret":"`+newSecret(t)+`"}`), http.StatusNotFound, `{"error":"fleet not found"}`)
}

// Two rotations from the same secret: the store takes the first, the second is told 409 instead of
// leaving its caller with a secret the fleet does not hold.
func TestSetSecretHashIsCompareAndSwap(t *testing.T) {
	d := setupDel(t, nil)
	ctx := context.Background()
	f, err := d.st.Fleet(ctx, d.id)
	if err != nil {
		t.Fatal(err)
	}
	_, h1, _ := auth.NewSecret()
	_, h2, _ := auth.NewSecret()
	if err := d.st.SetSecretHash(ctx, d.id, f.SecretHash, h1); err != nil {
		t.Fatal(err)
	}
	if err := d.st.SetSecretHash(ctx, d.id, f.SecretHash, h2); !errors.Is(err, store.ErrChanged) {
		t.Fatalf("second swap from the same hash: %v, want ErrChanged", err)
	}
	if err := d.st.SetSecretHash(ctx, "nosuchfleet", f.SecretHash, h2); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown fleet: %v, want ErrNotFound", err)
	}
	if got, _ := d.st.Fleet(ctx, d.id); got.SecretHash != h1 {
		t.Fatal("the losing swap changed the hash")
	}
}
