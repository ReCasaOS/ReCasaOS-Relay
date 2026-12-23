// Command enrolment runs the recasaos-relay enrolment service.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ReCasaOS/recasaos-relay/internal/admin"
	"github.com/ReCasaOS/recasaos-relay/internal/autoban"
	"github.com/ReCasaOS/recasaos-relay/internal/dnszone"
	"github.com/ReCasaOS/recasaos-relay/internal/fleets"
	"github.com/ReCasaOS/recasaos-relay/internal/gc"
	"github.com/ReCasaOS/recasaos-relay/internal/headscale"
	"github.com/ReCasaOS/recasaos-relay/internal/journal"
	"github.com/ReCasaOS/recasaos-relay/internal/meter"
	"github.com/ReCasaOS/recasaos-relay/internal/policy"
	"github.com/ReCasaOS/recasaos-relay/internal/server"
	"github.com/ReCasaOS/recasaos-relay/internal/store"
)

// version is set at build time (-ldflags "-X main.version=v1.2.3"); the admin page shows it.
var version = "dev"

// readDirs splits a comma-separated list of folders, without spaces or empty items.
func readDirs(s string) []string {
	var out []string
	for _, d := range strings.Split(s, ",") {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// lookupenv is def only when key is unset: set empty, it stays empty (an off switch).
func lookupenv(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envPositive reads a positive integer, def when unset.
func envPositive(key string, def int) (int, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%s: a positive integer", key)
	}
	return n, nil
}

// journalLimits reads LOG_KEEP (at most 7 days) and LOG_MAX_SIZE (bytes, default 256 MiB).
func journalLimits() (keep time.Duration, size int64, err error) {
	if keep, err = time.ParseDuration(getenv("LOG_KEEP", "168h")); err != nil || keep <= 0 || keep > 168*time.Hour {
		return 0, 0, fmt.Errorf("LOG_KEEP: want a duration above 0 and at most 168h, got %q", os.Getenv("LOG_KEEP"))
	}
	if size, err = strconv.ParseInt(getenv("LOG_MAX_SIZE", "268435456"), 10, 64); err != nil || size <= 0 {
		return 0, 0, fmt.Errorf("LOG_MAX_SIZE: want a positive number of bytes, got %q", os.Getenv("LOG_MAX_SIZE"))
	}
	return keep, size, nil
}

// openJournal opens the journal; the relay must not stop because of its log, so a failure is
// reported on stderr and gives nil (no journal).
func openJournal(dir, svc string, keep time.Duration, size int64) *journal.Writer {
	jw, err := journal.Open(dir, svc, keep, size, time.Now)
	if err != nil {
		log.Printf("journal disabled: %v", err)
		return nil
	}
	return jw
}

// closeJournal flushes the journal, but a hanging disk must not hold the shutdown for more than 5 s.
func closeJournal(jw *journal.Writer) {
	done := make(chan struct{})
	go func() { jw.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	cfg, err := server.ConfigFromEnv()
	if err != nil {
		return err
	}
	abCfg, abOn, err := autoBanFromEnv()
	if err != nil {
		return err
	}
	var abp atomic.Pointer[autoBan] // set once the store is open: front's lines may arrive before
	observe := func(e journal.Entry) {
		if a := abp.Load(); a != nil {
			a.Front(e)
		}
	}
	var jw *journal.Writer // nil with LOG_DIR set empty: every journal call is then a no-op
	if dir := lookupenv("LOG_DIR", "/data/logs"); dir != "" {
		keep, size, err := journalLimits()
		if err != nil {
			return err
		}
		if jw = openJournal(dir, "enrolment", keep, size); jw != nil {
			log.SetOutput(io.MultiWriter(os.Stderr, jw.Log()))
			defer closeJournal(jw)
		}
		// front's access log (the Caddyfile's `(journal)`) in front-*.jsonl next to ours; set empty: off.
		if addr := lookupenv("LOG_INGEST_ADDR", ":8083"); addr != "" {
			if fw := openJournal(dir, "front", keep, size); fw != nil {
				defer closeJournal(fw)
				if l, err := net.Listen("tcp", addr); err != nil {
					log.Printf("front access log not kept: %v", err)
				} else {
					defer l.Close()
					go serveIngest(l, fw, observe)
				}
			}
		}
	}
	apiKey := os.Getenv("HEADSCALE_API_KEY")
	if apiKey == "" {
		return errors.New("HEADSCALE_API_KEY is required (docker compose exec headscale headscale apikeys create)")
	}
	storePath := getenv("STORE_PATH", "/data/relay.db")
	st, err := store.Open(storePath)
	if err != nil {
		return err
	}
	defer st.Close()

	hs := headscale.New(getenv("HEADSCALE_URL", "http://headscale:8080"), apiKey, nil)
	pol := policy.NewWriter(st, hs)
	// One remover (and so one set of per-fleet locks) for the HTTP handlers and the janitor.
	remover := &fleets.Remover{Store: st, Headscale: hs, Policy: pol, Locks: &fleets.Locks{}, Journal: jw}
	reference, err := parseBytes(os.Getenv("MONTHLY_TRAFFIC_REFERENCE"))
	if err != nil {
		return fmt.Errorf("MONTHLY_TRAFFIC_REFERENCE: %w", err)
	}
	connsPerIP, err := envPositive("CONNS_PER_IP", 256)
	if err != nil {
		return err
	}
	connsPerBox, err := envPositive("CONNS_PER_IP_PER_BOX", 64)
	if err != nil {
		return err
	}
	// Traffic metering needs the derper's debug key; without it nothing is metered (the key is never logged).
	var mtr *meter.Meter
	if key := os.Getenv("DERPER_DEBUG_KEY"); key != "" {
		mtr = &meter.Meter{Source: meter.NewDerper(getenv("DERPER_URL", "http://derper:8090"), key, nil), Nodes: hs, Store: st}
	} else {
		log.Printf("traffic metering is off: DERPER_DEBUG_KEY is not set")
	}
	// Relay-side protection of shared apps, only with sharing: the filter routes `share` polls exist
	// only then, and without them nothing would use the feeds or DB-IP. Its retention runs either
	// way (nil pointers below: the handlers and the page treat them as absent).
	var autoBanDep server.AutoBan // never a nil *autoBan in the interface
	var adminAutoBan admin.AutoBan
	prot := newProtection(st, storePath, cfg.ShareDomain != "", cfg.FilterMaxEntries, cfg.CommunityMinFleetAge, jw)
	if abOn && cfg.ShareDomain != "" {
		ab := &autoBan{det: autoban.New(abCfg, time.Now), store: st, compiler: prot.compiler, journal: jw, now: time.Now,
			shareDom: strings.ToLower(cfg.ShareDomain), dir: filepath.Dir(storePath)}
		ab.restore()
		defer ab.save()
		abp.Store(ab)
		abCfg = ab.Thresholds()
		log.Printf("autoban: on (404: %d, names: %d, traps: %d, window: %s)", abCfg.NotFound, abCfg.Names, abCfg.Traps, abCfg.Window)
		if lookupenv("LOG_DIR", "/data/logs") == "" || lookupenv("LOG_INGEST_ADDR", ":8083") == "" {
			log.Printf("autoban: no front log ingest, only unknown share names are watched")
		}
		autoBanDep, adminAutoBan = ab, ab
	}
	srvDeps := server.Deps{Store: st, Headscale: hs, PolicyHook: pol.Hook, Remover: remover,
		Protect: prot.compiler, Community: prot.engine, Journal: jw, AutoBan: autoBanDep}
	// The operator page, under /admin, only when ADMIN_TOKEN is set (404 otherwise).
	var adminH http.Handler
	stopStreams := make(chan struct{}) // closed by srv.Shutdown: the live journals must not hold it
	if tok := os.Getenv("ADMIN_TOKEN"); tok != "" {
		deps := admin.Deps{Store: st, Headscale: hs, Remover: remover, Journal: jw, Shutdown: stopStreams, AutoBan: adminAutoBan,
			Disk: func() (int, bool) { return diskUsed(filepath.Dir(storePath)) }}
		// Read by /admin/journal: ours and front's (ingested) in /data/logs, share's volume; set empty: off.
		if dirs := readDirs(lookupenv("LOG_READ_DIRS", "/data/logs,/logs/share")); dirs != nil {
			deps.JournalReader = &journal.Reader{Dirs: dirs}
		}
		if mtr != nil { // never put a nil *Meter in the interface
			deps.Meter = mtr
		}
		deps.Feeds, deps.Geo, deps.Protect = prot.feeds, prot.geo, prot.compiler
		adminH, err = admin.New(admin.Config{Token: tok, NodesPerFleet: cfg.NodesPerFleet, MaxFleets: cfg.MaxFleets,
			ClientHeader: cfg.TrustedProxyHeader, MonthlyReference: reference, Version: version,
			ConnsPerIP: connsPerIP, ConnsPerIPPerBox: connsPerBox, IdleAfter: cfg.IdleAfter}, deps)
		if err != nil {
			return err
		}
	}
	srvDeps.Admin = adminH
	srv := &http.Server{
		Addr:              getenv("LISTEN_ADDR", ":8081"),
		Handler:           server.New(cfg, srvDeps),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      45 * time.Second, // a create-fleet call may wait on Headscale (20 s) and its rollback
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	srv.RegisterOnShutdown(func() { close(stopStreams) })

	// The delegated zone box.<SHARE_DOMAIN>, only when sharing is on; bound now so a bad address or a
	// busy port stops the start instead of failing later.
	var zone *dnszone.Zone
	var dnsPC net.PacketConn
	var dnsL net.Listener
	if cfg.ShareDomain != "" { // validated by ConfigFromEnv
		zone, dnsPC, dnsL, err = listenZone(cfg.ShareDomain, st)
		if err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// ListenAndServe returns as soon as Shutdown starts, not when in-flight handlers finish: wait for
	// Shutdown itself before the deferred store.Close runs.
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}()
	// The janitor starts with the server, after the policy is in place, and Run returns only once its
	// tick in flight has: the store must not be closed under it.
	janitorStarted, janitorDone := false, make(chan struct{})
	meterStarted, meterDone := false, make(chan struct{})
	zoneStarted, zoneDone := false, make(chan struct{})
	protectStarted, protectDone := false, make(chan struct{})
	var zoneErr error // written by the zone goroutine, read after zoneDone is closed
	waitJanitor := func() {
		if zone != nil {
			<-zoneDone
		}
		if janitorStarted {
			<-janitorDone
		}
		if protectStarted {
			<-protectDone
		}
		if mtr != nil && meterStarted {
			<-meterDone
		}
	}
	// Headscale allows everything until it has a policy: apply the deny-by-default one first, and
	// refuse to start (exit non-zero) if that cannot be done.
	err = serveAfterPolicy(ctx, func(ctx context.Context) error { return pol.SyncWithRetry(ctx, 8, time.Second) },
		func() error {
			janitorStarted = true
			go func() {
				defer close(janitorDone)
				gc.Run(ctx, gc.Deps{Remover: remover, IdleAfter: cfg.IdleAfter, JoinKeyTTL: cfg.JoinKeyTTL}, cfg.GCEvery)
			}()
			protectStarted = true
			go func() {
				defer close(protectDone)
				prot.run(ctx, time.Minute)
			}()
			if mtr != nil {
				meterStarted = true
				go func() {
					defer close(meterDone)
					mtr.Run(ctx, 15*time.Second)
				}()
			}
			if zone != nil {
				zoneStarted = true
				go func() {
					defer close(zoneDone)
					if err := zone.Serve(ctx, dnsPC, dnsL); err != nil {
						zoneErr = err
						log.Printf("dns: %v", err)
						stop() // shuts the HTTP server down too
					}
				}()
				log.Printf("dns zone %s listening on %s", zone.Origin, dnsPC.LocalAddr())
			}
			log.Printf("enrolment listening on %s", srv.Addr)
			return srv.ListenAndServe()
		})
	if !errors.Is(err, http.ErrServerClosed) {
		if zone != nil && !zoneStarted { // the policy failed first: release the sockets
			dnsPC.Close()
			dnsL.Close()
			close(zoneDone)
		}
		stop() // listen failed: let the goroutines finish instead of leaking
		<-done
		waitJanitor()
		return err
	}
	<-done
	waitJanitor()
	return zoneErr // non-nil only if the DNS server died and took the process down
}

// listenZone builds the zone for domain (SHARE_DOMAIN is the delegated zone itself, e.g. box.recasaos.org; the TXT answers come from the store) and binds UDP and TCP
// on LISTEN_DNS (default :53). SHARE_PUBLIC_IP is required, SHARE_PUBLIC_IP6 optional.
func listenZone(domain string, st store.Store) (*dnszone.Zone, net.PacketConn, net.Listener, error) {
	ip4, err := netip.ParseAddr(os.Getenv("SHARE_PUBLIC_IP"))
	if err != nil || !ip4.Is4() {
		return nil, nil, nil, errors.New("SHARE_PUBLIC_IP is required with SHARE_DOMAIN (the relay's public IPv4)")
	}
	var ip6 netip.Addr
	if v := os.Getenv("SHARE_PUBLIC_IP6"); v != "" {
		if ip6, err = netip.ParseAddr(v); err != nil || !ip6.Is6() || ip6.Is4In6() {
			return nil, nil, nil, fmt.Errorf("SHARE_PUBLIC_IP6: %q is not an IPv6 address", v)
		}
	}
	psl := strings.TrimSpace(os.Getenv("SHARE_PSL_TXT"))
	if len(psl) > 255 { // one TXT character-string
		return nil, nil, nil, fmt.Errorf("SHARE_PSL_TXT: %d bytes, at most 255", len(psl))
	}
	addr := getenv("LISTEN_DNS", ":53")
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, nil, nil, err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return nil, nil, nil, err
	}
	z := &dnszone.Zone{Origin: strings.ToLower(strings.TrimSpace(domain)), A: ip4, AAAA: ip6, PSLTXT: psl,
		TXT: func(ctx context.Context, n string) (string, bool, error) { return st.ACMEValue(ctx, n, time.Now()) }}
	return z, pc, l, nil
}

// serveAfterPolicy runs applyPolicy and only then serve; if the policy cannot be applied, serve is
// never called.
func serveAfterPolicy(ctx context.Context, applyPolicy func(context.Context) error, serve func() error) error {
	if err := applyPolicy(ctx); err != nil {
		return fmt.Errorf("applying the access policy (refusing to serve without it): %w", err)
	}
	return serve()
}

// parseBytes reads a byte count with an optional decimal K, M, G or T suffix, any case, and an optional
// trailing B ("100G", "1.5 GB", "2t"); blank is 0.
func parseBytes(in string) (int64, error) {
	s := strings.TrimSpace(in)
	if s == "" {
		return 0, nil
	}
	if n := len(s); s[n-1] == 'B' || s[n-1] == 'b' {
		s = s[:n-1]
	}
	mult := 1.0
	if n := len(s); n > 0 {
		if i := strings.Index("KMGT", strings.ToUpper(s[n-1:])); i >= 0 {
			mult = [...]float64{1e3, 1e6, 1e9, 1e12}[i]
			s = s[:n-1]
		}
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || !(f >= 0 && f*mult < 9e18) { // negated so NaN fails too; the cap keeps int64 from overflowing
		return 0, fmt.Errorf("invalid byte count %q", in)
	}
	return int64(math.Round(f * mult)), nil
}
