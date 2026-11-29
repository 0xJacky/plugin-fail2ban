package enforcer

import (
	"context"
	"net/netip"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"
)

// Status reports the current state of the ban enforcer.
type Status struct {
	Backend          string `json:"backend"`
	IncludeDirective string `json:"include_directive"`
	ActiveRuleCount  int    `json:"active_rule_count"`
	ShardCount       int    `json:"shard_count"`
	LastSyncAt       int64  `json:"last_sync_at"`
	LastSyncChanged  bool   `json:"last_sync_changed"`
	LastError        string `json:"last_error,omitempty"`
	PendingDirty     bool   `json:"pending_dirty"`
}

// Enforcer applies the active ban set to the underlying blocking mechanism
// (default: debounced Nginx snippets; extensible to Linux nftables/ipset).
type Enforcer interface {
	Start()
	Stop(ctx context.Context)
	MarkDirty()
	FlushNow(ctx context.Context) error
	Status() Status
	IncludeDirective() string
}

// SnippetHost abstracts host.* calls needed by SnippetEnforcer for testability.
type SnippetHost interface {
	Ready() bool
	Info() sdk.Info
	NginxSnippetPut(ctx context.Context, name, content string) (changed bool, include string, err error)
	NginxSnippetDelete(ctx context.Context, name string) (removed bool, err error)
	NginxSnippetList(ctx context.Context) ([]protocol.HostNginxSnippet, error)
	Notify(ctx context.Context, level, title, content string, details any) error
}

var protectedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("fe80::/10"),
}

// FilterSafeBanIPs filters out invalid, zoned IPv6, loopback, unspecified,
// link-local, catch-all (0.0.0.0/0, ::/0), and whitelisted IPs/CIDRs so the
// plugin can never emit an invalid nginx `deny` directive or self-lock the host.
func FilterSafeBanIPs(rawIPs []string, whitelist []netip.Prefix) []string {
	safe := make([]string, 0, len(rawIPs))
	seen := make(map[string]struct{}, len(rawIPs))

	for _, raw := range rawIPs {
		s := strings.TrimSpace(raw)
		if s == "" || strings.Contains(s, "%") {
			continue
		}

		var (
			pref  netip.Prefix
			canon string
		)
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.IsValid() || p.Bits() <= 0 {
				continue
			}
			// Never allow overly broad prefixes (e.g., 0.0.0.0/0 or ::/0).
			if p.Addr().Is4() && p.Bits() < 8 {
				continue
			}
			if p.Addr().Is6() && p.Bits() < 32 {
				continue
			}
			pref = p.Masked()
			if pref.IsSingleIP() {
				canon = pref.Addr().Unmap().String()
			} else {
				canon = pref.String()
			}
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil || !addr.IsValid() || addr.Zone() != "" {
				continue
			}
			addr = addr.Unmap()
			pref = netip.PrefixFrom(addr, addr.BitLen())
			canon = addr.String()
		}

		if isProtectedPrefix(pref) || overlapsWhitelist(pref, whitelist) {
			continue
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		safe = append(safe, canon)
	}
	return safe
}

func isProtectedPrefix(pref netip.Prefix) bool {
	if !pref.IsValid() || pref.Bits() == 0 {
		return true
	}
	addr := pref.Addr()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return true
	}
	for _, p := range protectedPrefixes {
		if pref.Overlaps(p) {
			return true
		}
	}
	return false
}

func overlapsWhitelist(pref netip.Prefix, whitelist []netip.Prefix) bool {
	for _, wl := range whitelist {
		if wl.IsValid() && pref.Overlaps(wl) {
			return true
		}
	}
	return false
}
