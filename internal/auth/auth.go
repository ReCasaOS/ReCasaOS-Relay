// Package auth verifies box signatures and handles fleet secrets.
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"filippo.io/edwards25519"
)

const skew = 120 * time.Second

// ErrUnauthorized wraps every VerifyBox failure; handlers answer 401 on errors.Is.
var ErrUnauthorized = errors.New("auth: unauthorized")

var (
	errBadHeaders = errors.New("auth: missing or malformed box headers")
	errSkew       = errors.New("auth: box time outside accepted window")
	errBadSig     = errors.New("auth: bad box signature")
	errReplay     = errors.New("auth: signature already used")
	errWeakKey    = errors.New("auth: small-order box key")

	// Strict rejects non-canonical spellings (non-zero trailing bits), which would
	// otherwise let one signature be replayed under 15 alternate encodings.
	enc = base64.RawURLEncoding.Strict()

	// seen maps a used signature (decoded bytes, not the header text) to the moment
	// it can no longer pass the time check. TLS is mandatory in front of this
	// service (a signature is bearer-like within the window) and a restart empties
	// seen, so a replay is possible for up to 120 s after one.
	mu        sync.Mutex
	seen      = map[string]time.Time{}
	lastSweep time.Time
	sweeps    int // test hook: number of full sweeps run
)

// sweepEvery bounds how often seen is scanned, keeping verification amortised O(1).
const sweepEvery = time.Second

// maxSeen caps seen so a flood of fresh signatures (keys are free to mint) cannot grow it without
// bound; when full, the tenth of entries closest to expiry is dropped. A var for tests.
var maxSeen = 100_000

func resetSeen() {
	mu.Lock()
	seen = map[string]time.Time{}
	lastSweep = time.Time{}
	sweeps = 0
	mu.Unlock()
}

// Message is the string a box signs: method, path and box time (X-Box-Time).
func Message(method, path, ts string) string { return method + " " + path + "\n" + ts }

// VerifyBox authenticates a request signed by a box over Message(method, path, time)
// and returns the box's public key. A signature is accepted once, within ±120 s of now.
// Callers that key anything by box identity must use the returned decoded key
// bytes, never the X-Box-Key header text.
func VerifyBox(r *http.Request, now time.Time) (ed25519.PublicKey, error) {
	pub, err := verifyBox(r, now)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnauthorized, err)
	}
	return pub, nil
}

func verifyBox(r *http.Request, now time.Time) (ed25519.PublicKey, error) {
	pub, err := enc.DecodeString(r.Header.Get("X-Box-Key"))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errBadHeaders
	}
	if err := rejectSmallOrder(pub); err != nil {
		return nil, err
	}
	sig, err := enc.DecodeString(r.Header.Get("X-Box-Signature"))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errBadHeaders
	}
	tsStr := r.Header.Get("X-Box-Time")
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return nil, errBadHeaders
	}
	boxTime := time.Unix(ts, 0)
	if d := now.Sub(boxTime); d > skew || d < -skew {
		return nil, errSkew
	}
	if !ed25519.Verify(pub, []byte(Message(r.Method, r.URL.Path, tsStr)), sig) {
		return nil, errBadSig
	}

	mu.Lock()
	defer mu.Unlock()
	if now.Sub(lastSweep) >= sweepEvery {
		for k, exp := range seen {
			if now.After(exp) {
				delete(seen, k)
			}
		}
		lastSweep = now
		sweeps++
	}
	if _, dup := seen[string(sig)]; dup {
		return nil, errReplay
	}
	if len(seen) >= maxSeen {
		dropOldest()
	}
	seen[string(sig)] = boxTime.Add(skew)
	return ed25519.PublicKey(pub), nil
}

// dropOldest deletes the tenth (at least one) of seen closest to expiry: those signatures are the
// nearest to failing the time check anyway. O(n log n) once per maxSeen/10 insertions. mu is held.
func dropOldest() {
	type used struct {
		sig string
		exp time.Time
	}
	all := make([]used, 0, len(seen))
	for sig, exp := range seen {
		all = append(all, used{sig, exp})
	}
	slices.SortFunc(all, func(a, b used) int { return a.exp.Compare(b.exp) })
	// A count, not a cut-off time: box times are whole seconds, so many signatures expire together.
	for _, u := range all[:max(len(all)/10, 1)] {
		delete(seen, u.sig)
	}
}

// NewSecret returns a random fleet secret and its sha256 hex hash (the only form stored).
func NewSecret() (secret, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	secret = hex.EncodeToString(b)
	return secret, hashOf(secret), nil
}

// HashSecret returns the stored form of a secret a caller chose, or false if it is not in the form
// NewSecret makes (64 lowercase hex digits, 32 random bytes): a secret's strength is its length.
func HashSecret(secret string) (string, bool) {
	if len(secret) != 64 {
		return "", false
	}
	for _, c := range secret {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false
		}
	}
	return hashOf(secret), true
}

// CheckSecret reports whether secret matches hash, in constant time.
func CheckSecret(secret, hash string) bool {
	if secret == "" || hash == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hashOf(secret)), []byte(hash)) == 1
}

func hashOf(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// rejectSmallOrder refuses a key that is not a curve point or whose order divides 8 (cofactor times
// the point is the identity). Such a key lets anyone forge signatures without a secret: with
// R = identity and S = 0 the check [S]B = R + [k]A holds whenever [k]A is the identity. Go's
// decoder accepts non-canonical encodings (y >= p, sign bit on x = 0), so testing the decoded
// point is the only complete check; a list of encodings is not.
func rejectSmallOrder(pub []byte) error {
	p, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		return errBadHeaders
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return errWeakKey
	}
	return nil
}
