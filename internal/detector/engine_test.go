package detector

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/3130585774/plugin-fail2ban/internal/store"
)

type mockDirty struct {
	count atomic.Int32
}

func (m *mockDirty) MarkDirty() {
	m.count.Add(1)
}

func TestShardedWindowBoundedLRU(t *testing.T) {
	sw := NewShardedWindow(256)
	now := int64(1700000000)

	// Flood with 2,000 unique IPs; total size must stay bounded <= 256.
	for i := 0; i < 2000; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", i/256, i%256)
		sw.Record(ip, JailHTTP404Scan, now, 60, true, fmt.Sprintf("/p/%d", i))
	}
	if sz := sw.Size(); sz > 256 {
		t.Fatalf("expected bounded size <= 256, got %d", sz)
	}
}

func TestShardedWindowURIDeduplication(t *testing.T) {
	sw := NewShardedWindow(1024)
	now := int64(1700000000)

	// Repeating the same URI path should only count once.
	for i := 0; i < 10; i++ {
		c := sw.Record("203.0.113.5", JailHTTP404Scan, now+int64(i), 60, true, "/missing-page")
		if c != 1 {
			t.Fatalf("expected dedup count=1 on repeat URI, got %d", c)
		}
	}

	// Distinct URI paths should increment the counter.
	c2 := sw.Record("203.0.113.5", JailHTTP404Scan, now+11, 60, true, "/other-page")
	if c2 != 2 {
		t.Fatalf("expected count=2 for second unique URI, got %d", c2)
	}
}

func TestEngineJailsAndRecidive(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	dirty := &mockDirty{}
	eng, err := NewEngine(st, dirty, nil, store.DefaultGlobalConfig())
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. Static asset 404s (.ico, .png) must NOT trigger http-404-scan.
	for i := 0; i < 20; i++ {
		eng.processLogEntry(ctx, sdk.LogEntry{
			LogPath: "/var/log/nginx/site.log",
			LogEntry: protocol.LogEntry{
				RemoteAddr:    "203.0.113.42",
				Status:        404,
				RequestMethod: "GET",
				RequestURI:    fmt.Sprintf("/img/missing-%d.png", i),
			},
		})
	}
	if n, _ := st.CountActiveBans(ctx); n != 0 {
		t.Fatalf("expected 0 bans for excluded static asset 404s, got %d", n)
	}

	// 2. 15 unique 404 paths MUST trigger http-404-scan.
	for i := 0; i < 15; i++ {
		eng.processLogEntry(ctx, sdk.LogEntry{
			LogPath: "/var/log/nginx/site.log",
			LogEntry: protocol.LogEntry{
				RemoteAddr:    "203.0.113.42",
				Status:        404,
				RequestMethod: "GET",
				RequestURI:    fmt.Sprintf("/admin-scan-%d?rand=%d", i, i),
			},
		})
	}
	bans, total, err := st.ListBans(ctx, store.BanQuery{})
	if err != nil || total != 1 || bans[0].Jail != JailHTTP404Scan {
		t.Fatalf("expected 1 http-404-scan ban, got total=%d bans=%+v err=%v", total, bans, err)
	}
	firstDur := bans[0].ExpiresAt - bans[0].BannedAt
	if firstDur != 3600 {
		t.Fatalf("expected first ban duration 3600s, got %d", firstDur)
	}

	// 3. Unban and trigger again -> recidive-escalation should bump duration to 86400s (24h).
	_, _, _ = st.RemoveBan(ctx, "203.0.113.42", "test", "unban", "test")
	eng.MarkUnbanned("203.0.113.42")
	for i := 0; i < 15; i++ {
		eng.processLogEntry(ctx, sdk.LogEntry{
			LogPath: "/var/log/nginx/site.log",
			LogEntry: protocol.LogEntry{
				RemoteAddr:    "203.0.113.42",
				Status:        404,
				RequestMethod: "GET",
				RequestURI:    fmt.Sprintf("/second-scan-%d", i),
			},
		})
	}
	bans, total, _ = st.ListBans(ctx, store.BanQuery{})
	if total != 1 || bans[0].OffenseCount != 2 {
		t.Fatalf("expected recidive offense_count=2, got %+v", bans)
	}
	if dur := bans[0].ExpiresAt - bans[0].BannedAt; dur != 86400 {
		t.Fatalf("expected escalated duration 86400s, got %d", dur)
	}

	// 4. Sensitive probe (/.env) triggers in 3 hits.
	for i := 0; i < 3; i++ {
		eng.processLogEntry(ctx, sdk.LogEntry{
			LogEntry: protocol.LogEntry{
				RemoteAddr: "198.51.100.77",
				Status:     404,
				RequestURI: "/.env",
			},
		})
	}
	// 5. Bad bot (sqlmap) triggers in 2 hits.
	for i := 0; i < 2; i++ {
		eng.processLogEntry(ctx, sdk.LogEntry{
			LogEntry: protocol.LogEntry{
				RemoteAddr: "198.51.100.88",
				Status:     200,
				RequestURI: "/",
				UserAgent:  "sqlmap/1.7.2#stable",
			},
		})
	}
	// 6. Loopback IP (127.0.0.1) must NEVER be banned even on sensitive probe.
	for i := 0; i < 10; i++ {
		eng.processLogEntry(ctx, sdk.LogEntry{
			LogEntry: protocol.LogEntry{
				RemoteAddr: "127.0.0.1",
				Status:     404,
				RequestURI: "/.env",
			},
		})
	}
	// 7. Nginx UI login guard triggers in 5 failed logins.
	for i := 0; i < 5; i++ {
		eng.HandleLoginFailed(ctx, "198.51.100.99")
	}

	active, _ := st.CountActiveBans(ctx)
	if active != 4 {
		t.Fatalf("expected 4 active bans (404-scan, sensitive-probe, bad-bot, login-guard), got %d", active)
	}
	if dirty.count.Load() < 4 {
		t.Fatalf("expected enforcer MarkDirty called >= 4 times, got %d", dirty.count.Load())
	}
}

func TestEngineAsyncPushFastAck(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	eng, err := NewEngine(st, &mockDirty{}, nil, store.DefaultGlobalConfig())
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.Start()
	defer eng.Stop()

	batch := make([]sdk.LogEntry, 512)
	for i := range batch {
		batch[i] = sdk.LogEntry{
			LogEntry: protocol.LogEntry{
				RemoteAddr: fmt.Sprintf("203.0.113.%d", (i%250)+1),
				Status:     200,
				RequestURI: "/ok",
			},
		}
	}
	start := time.Now()
	accepted, err := eng.Push(context.Background(), batch)
	if err != nil || accepted != 512 {
		t.Fatalf("Push: accepted=%d err=%v", accepted, err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Push took too long (%v), must ack promptly", elapsed)
	}
}

func TestReloadActiveCacheLoadsOver500Bans(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	now := time.Now().Unix()
	const totalBans = 650
	for i := 0; i < totalBans; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", i/250, (i%250)+1)
		if _, _, _, err := st.UpsertBan(ctx, store.BanRecord{
			IP:        ip,
			Jail:      "manual",
			Reason:    "bulk seed",
			BannedAt:  now,
			ExpiresAt: 0, // permanent
			CreatedBy: "admin",
		}, false); err != nil {
			t.Fatalf("seed ban %d: %v", i, err)
		}
	}

	eng, err := NewEngine(st, &mockDirty{}, nil, store.DefaultGlobalConfig())
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if len(eng.activeCache) != totalBans {
		t.Fatalf("activeCache loaded %d entries, want all %d", len(eng.activeCache), totalBans)
	}
	if !eng.isProtectedOrBanned("198.51.2.150", "198.51.2.150") {
		t.Fatalf("expected ban #650 to be present in activeCache after restart")
	}
}

func TestAutoBanNeverOverwritesManualOrPermanentBan(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	now := time.Now().Unix()

	// Seed a manual permanent ban and a manual temporary ban.
	if _, _, _, err := st.UpsertBan(ctx, store.BanRecord{
		IP:        "203.0.113.100",
		Jail:      "manual",
		Reason:    "manual permanent",
		BannedAt:  now,
		ExpiresAt: 0,
		CreatedBy: "admin",
	}, false); err != nil {
		t.Fatalf("seed manual permanent: %v", err)
	}
	if _, _, _, err := st.UpsertBan(ctx, store.BanRecord{
		IP:        "203.0.113.101",
		Jail:      "manual",
		Reason:    "manual temp",
		BannedAt:  now,
		ExpiresAt: now + 7200,
		CreatedBy: "admin",
	}, false); err != nil {
		t.Fatalf("seed manual temp: %v", err)
	}

	eng, err := NewEngine(st, &mockDirty{}, nil, store.DefaultGlobalConfig())
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Attempt automatic ban directly (simulating worst-case cache miss).
	eng.triggerBan(ctx, "203.0.113.100", JailHTTP404Scan, "auto scan", "/var/log/nginx/access.log", 15, 3600, now)
	eng.triggerBan(ctx, "203.0.113.101", JailHTTP404Scan, "auto scan", "/var/log/nginx/access.log", 15, 3600, now)

	bans, err := st.ListAllActiveBans(ctx)
	if err != nil {
		t.Fatalf("ListAllActiveBans: %v", err)
	}
	byIP := make(map[string]store.BanRecord, len(bans))
	for _, b := range bans {
		byIP[b.IP] = b
	}

	if b := byIP["203.0.113.100"]; b.Jail != "manual" || b.ExpiresAt != 0 || b.OffenseCount != 1 {
		t.Fatalf("manual permanent ban was mutated: %+v", b)
	}
	if b := byIP["203.0.113.101"]; b.Jail != "manual" || b.ExpiresAt != now+7200 || b.OffenseCount != 1 {
		t.Fatalf("manual temporary ban was mutated: %+v", b)
	}
	if oc, _ := st.GetOffenseCount(ctx, "203.0.113.100", now); oc != 0 {
		t.Fatalf("recidive_history should not be inflated for protected manual ban, got %d", oc)
	}
	if eng.Stats().BansTriggered != 0 {
		t.Fatalf("BansTriggered = %d, want 0 when existing manual bans preserved", eng.Stats().BansTriggered)
	}
}

func TestAuthBruteforceDisabledByDefaultAndScopedToLoginPaths(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	eng, err := NewEngine(st, &mockDirty{}, nil, store.DefaultGlobalConfig())
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	var authJail store.JailConfig
	for _, j := range eng.ListJails() {
		if j.ID == JailHTTPAuthBruteforce {
			authJail = j
			break
		}
	}
	if authJail.Enabled {
		t.Fatalf("http-auth-bruteforce must be disabled by default")
	}
	if len(authJail.PathPrefixes) == 0 {
		t.Fatalf("http-auth-bruteforce should have default login PathPrefixes")
	}

	// Enable the rule and verify normal 403 paths are ignored while /login 401 triggers ban.
	authJail.Enabled = true
	authJail.Threshold = 3
	if _, err := eng.UpdateJail(context.Background(), authJail); err != nil {
		t.Fatalf("UpdateJail: %v", err)
	}

	ctx := context.Background()
	for i := 0; i < 5; i++ {
		eng.processLogEntry(ctx, sdk.LogEntry{
			LogPath: "/var/log/nginx/access.log",
			LogEntry: protocol.LogEntry{
				RemoteAddr:    "198.51.100.77",
				Status:        403,
				RequestMethod: "GET",
				RequestURI:    "/private/report",
			},
		})
	}
	if eng.isProtectedOrBanned("198.51.100.77", "198.51.100.77") {
		t.Fatalf("non-login 403 path should not trigger http-auth-bruteforce")
	}

	// /authors must NOT match /auth/
	for i := 0; i < 5; i++ {
		eng.processLogEntry(ctx, sdk.LogEntry{
			LogPath: "/var/log/nginx/access.log",
			LogEntry: protocol.LogEntry{
				RemoteAddr:    "198.51.100.79",
				Status:        403,
				RequestMethod: "GET",
				RequestURI:    "/authors",
			},
		})
	}
	if eng.isProtectedOrBanned("198.51.100.79", "198.51.100.79") {
		t.Fatalf("/authors should not match /auth/ prefix")
	}

	for i := 0; i < 3; i++ {
		eng.processLogEntry(ctx, sdk.LogEntry{
			LogPath: "/var/log/nginx/access.log",
			LogEntry: protocol.LogEntry{
				RemoteAddr:    "198.51.100.78",
				Status:        401,
				RequestMethod: "POST",
				RequestURI:    "/login",
			},
		})
	}
	if !eng.isProtectedOrBanned("198.51.100.78", "198.51.100.78") {
		t.Fatalf("expected /login 401 brute-force to trigger ban when enabled")
	}
}

func TestUpgradeMigrationDisablesLegacyAuthBruteforce(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	// Simulate legacy v0.1.0-0.1.5 saved jail (SchemaVersion 0, Enabled true, empty PathPrefixes).
	legacy := store.JailConfig{
		ID:             JailHTTPAuthBruteforce,
		Name:           "Auth & API Brute Force",
		Description:    "legacy",
		Enabled:        true,
		Threshold:      10,
		WindowSec:      180,
		BanDurationSec: 1800,
		StatusCodes:    []int{401, 403},
	}
	if err := st.SaveJailConfig(ctx, legacy); err != nil {
		t.Fatalf("SaveJailConfig: %v", err)
	}

	eng, err := NewEngine(st, &mockDirty{}, nil, store.DefaultGlobalConfig())
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	var migrated store.JailConfig
	for _, j := range eng.ListJails() {
		if j.ID == JailHTTPAuthBruteforce {
			migrated = j
			break
		}
	}
	if migrated.Enabled {
		t.Fatalf("legacy http-auth-bruteforce should be disabled after upgrade migration")
	}
	if migrated.SchemaVersion != CurrentJailSchemaVersion || len(migrated.PathPrefixes) == 0 {
		t.Fatalf("expected migrated v%d with PathPrefixes, got %+v", CurrentJailSchemaVersion, migrated)
	}
}

func TestIPv6AggregationAndActiveBanCapAndZonedRejection(t *testing.T) {
	if _, ok := NormalizeIP("fe80::1%eth0"); ok {
		t.Fatalf("NormalizeIP must reject zoned IPv6 address")
	}
	if _, ok := ParseCIDROrIP("fe80::1%eth0"); ok {
		t.Fatalf("ParseCIDROrIP must reject zoned IPv6 address")
	}

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := store.DefaultGlobalConfig()
	cfg.MaxActiveBans = 3
	cfg.IPv6BanPrefixBits = 64

	eng, err := NewEngine(st, &mockDirty{}, nil, cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	ctx := context.Background()

	// Rotate different IPv6 addresses inside the same /64 -> should produce ONE /64 ban!
	for i := 1; i <= 5; i++ {
		eng.processLogEntry(ctx, sdk.LogEntry{
			LogPath: "/var/log/nginx/access.log",
			LogEntry: protocol.LogEntry{
				RemoteAddr:    fmt.Sprintf("2001:db8:abcd:1234::%x", i),
				Status:        200,
				RequestMethod: "GET",
				RequestURI:    "/",
				UserAgent:     "sqlmap/1.8",
			},
		})
	}
	bans, err := st.ListAllActiveBans(ctx)
	if err != nil {
		t.Fatalf("ListAllActiveBans: %v", err)
	}
	if len(bans) != 1 || bans[0].IP != "2001:db8:abcd:1234::/64" {
		t.Fatalf("expected single aggregated /64 ban, got %+v", bans)
	}

	// Trigger 4 more distinct IPv4 bans -> hard cap (3) must keep active_bans <= 3.
	for ipIdx := 1; ipIdx <= 4; ipIdx++ {
		for hit := 0; hit < 2; hit++ {
			eng.processLogEntry(ctx, sdk.LogEntry{
				LogPath: "/var/log/nginx/access.log",
				LogEntry: protocol.LogEntry{
					RemoteAddr:    fmt.Sprintf("198.51.100.%d", ipIdx),
					Status:        200,
					RequestMethod: "GET",
					RequestURI:    "/",
					UserAgent:     "sqlmap/1.8",
				},
			})
		}
	}
	bans, err = st.ListAllActiveBans(ctx)
	if err != nil {
		t.Fatalf("ListAllActiveBans after cap: %v", err)
	}
	if len(bans) > 3 {
		t.Fatalf("active bans exceeded hard cap 3: got %d", len(bans))
	}

	// The in-memory cache must follow SQLite: evicted bans are dropped from it too.
	stored := make(map[string]bool, len(bans))
	for _, b := range bans {
		stored[b.IP] = true
	}
	eng.mu.RLock()
	cacheSize := len(eng.activeCache)
	for key := range eng.activeCache {
		if !stored[key] {
			t.Errorf("activeCache still holds evicted ban %q", key)
		}
	}
	eng.mu.RUnlock()
	if cacheSize > 3 {
		t.Fatalf("activeCache exceeded hard cap 3: got %d", cacheSize)
	}

	// Each evicted client is no longer reported banned and can be banned again.
	clients := map[string]string{"2001:db8:abcd:1234::/64": "2001:db8:abcd:1234::1"}
	for ipIdx := 1; ipIdx <= 4; ipIdx++ {
		ip := fmt.Sprintf("198.51.100.%d", ipIdx)
		clients[ip] = ip
	}
	var evictedKey, evictedIP string
	for key, ip := range clients {
		if !stored[key] {
			evictedKey, evictedIP = key, ip
			break
		}
	}
	if evictedKey == "" {
		t.Fatalf("expected at least one evicted ban, active bans: %+v", bans)
	}
	if eng.isProtectedOrBanned(evictedIP, evictedKey) {
		t.Fatalf("evicted ban %q is still reported banned by the engine", evictedKey)
	}
	for hit := 0; hit < 5; hit++ {
		eng.processLogEntry(ctx, sdk.LogEntry{
			LogPath: "/var/log/nginx/access.log",
			LogEntry: protocol.LogEntry{
				RemoteAddr:    evictedIP,
				Status:        200,
				RequestMethod: "GET",
				RequestURI:    "/",
				UserAgent:     "sqlmap/1.8",
			},
		})
	}
	if !eng.isProtectedOrBanned(evictedIP, evictedKey) {
		t.Fatalf("evicted client %q was not banned again", evictedKey)
	}
	bans, err = st.ListAllActiveBans(ctx)
	if err != nil {
		t.Fatalf("ListAllActiveBans after re-ban: %v", err)
	}
	rebanned := false
	for _, b := range bans {
		rebanned = rebanned || b.IP == evictedKey
	}
	if !rebanned || len(bans) > 3 {
		t.Fatalf("expected %q re-banned within cap 3, got %+v", evictedKey, bans)
	}
	eng.mu.RLock()
	cacheSize = len(eng.activeCache)
	eng.mu.RUnlock()
	if cacheSize != len(bans) {
		t.Fatalf("activeCache has %d entries, want %d to match active bans", cacheSize, len(bans))
	}
}

func TestDroppedAutoBanDoesNotMarkEmptyKeyBanned(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	now := time.Now().Unix()

	// The only active ban slot is held by a manual permanent ban.
	if _, _, _, err := st.UpsertBan(ctx, store.BanRecord{
		IP:        "203.0.113.100",
		Jail:      "manual",
		Reason:    "manual permanent",
		BannedAt:  now,
		ExpiresAt: 0,
		CreatedBy: "admin",
	}, false); err != nil {
		t.Fatalf("seed manual permanent: %v", err)
	}

	cfg := store.DefaultGlobalConfig()
	cfg.MaxActiveBans = 1
	eng, err := NewEngine(st, &mockDirty{}, nil, cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	eng.triggerBan(ctx, "198.51.100.7", JailHTTP404Scan, "auto scan", "/var/log/nginx/access.log", 15, 3600, now)

	eng.mu.RLock()
	_, emptyKey := eng.activeCache[""]
	_, dropped := eng.activeCache["198.51.100.7"]
	cacheSize := len(eng.activeCache)
	eng.mu.RUnlock()
	if emptyKey {
		t.Fatalf("dropped ban must not mark the empty key as banned")
	}
	if dropped || cacheSize != 1 {
		t.Fatalf("dropped ban must not enter activeCache: size=%d hasDropped=%v", cacheSize, dropped)
	}
	if eng.Stats().BansTriggered != 0 {
		t.Fatalf("BansTriggered = %d, want 0 for a dropped ban", eng.Stats().BansTriggered)
	}
}

func BenchmarkDetector5000RPS(b *testing.B) {
	st, err := store.Open(":memory:")
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	eng, err := NewEngine(st, &mockDirty{}, nil, store.DefaultGlobalConfig())
	if err != nil {
		b.Fatalf("NewEngine: %v", err)
	}
	ctx := context.Background()

	entries := make([]sdk.LogEntry, 1024)
	for i := range entries {
		entries[i] = sdk.LogEntry{
			LogPath: "/var/log/nginx/access.log",
			LogEntry: protocol.LogEntry{
				RemoteAddr:    fmt.Sprintf("198.51.%d.%d", (i/250)%250, (i%250)+1),
				Status:        404,
				RequestMethod: "GET",
				RequestURI:    fmt.Sprintf("/probe/%d", i%10),
				UserAgent:     "Mozilla/5.0",
			},
		}
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		eng.processLogEntry(ctx, entries[i%len(entries)])
	}
}
