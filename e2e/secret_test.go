//go:build e2e

package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
)

// rotate posts a new secret through the public front, authenticated with bearer.
func (r *rig) rotate(id, bearer, next string) int {
	r.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, r.frontURL+"/v1/fleets/"+id+"/secret", strings.NewReader(`{"secret":"`+next+`"}`))
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// TestFleetSecretRotation rotates a fleet's secret through the front, against a real Headscale and
// a real node: the old secret stops working, the new one lists the node and gives join keys, a
// retry with the new secret is accepted, and the node keeps running throughout.
//
//	go test -tags e2e ./e2e -run TestFleetSecretRotation -v -timeout 15m
func TestFleetSecretRotation(t *testing.T) {
	r := newRig(t)
	r.up()

	id, old := r.createFleet("A")
	a1 := r.startNode("A", "a1", r.joinKey(id, old))
	b := make([]byte, 32)
	rand.Read(b)
	next := hex.EncodeToString(b)

	if code := r.rotate(id, old, next); code != http.StatusNoContent {
		t.Fatalf("rotate: %d", code)
	}
	if code, _ := r.fleetCall(http.MethodGet, "/v1/fleets/"+id, old); code != http.StatusUnauthorized {
		t.Fatalf("old secret after rotation: %d", code)
	}
	code, body := r.fleetCall(http.MethodGet, "/v1/fleets/"+id, next)
	if code != http.StatusOK || !strings.Contains(string(body), `"hostname":"a1"`) {
		t.Fatalf("new secret: %d %s", code, body)
	}
	if code := r.rotate(id, old, next); code != http.StatusUnauthorized {
		t.Fatalf("retry with the old secret: %d", code)
	}
	if code := r.rotate(id, next, next); code != http.StatusNoContent {
		t.Fatalf("retry with the new secret: %d", code)
	}
	a2 := r.startNode("A", "a2", r.joinKey(id, next)) // the new secret gives keys that enrol
	r.mustReach(a1, a2)
}
