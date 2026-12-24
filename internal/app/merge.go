package app

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/lardan099/hyroute/internal/hysteria"
)

// MergeStats says what a subscription update changed.
type MergeStats struct {
	Added       int `json:"added"`
	Updated     int `json:"updated"`
	Removed     int `json:"removed"`
	MissingKept int `json:"missingKept"`
}

// connKey is a profile's connection identity: the share link without the
// name (all connection parameters, secrets included). The ports count as
// a set: servers saved by HyRoute up to v1.3.0-beta.3 repeat the link's
// authority port ("443,443,20000-30000"), the same link parses to
// "443,20000-30000" today.
func connKey(p hysteria.Profile) string {
	if p.Balance != nil {
		raw, _ := json.Marshal(p.Balance)
		return fmt.Sprintf("xray-balance:%x", sha256.Sum256(raw))
	}
	p.Name, p.ID, p.Source, p.Missing = "", "", "", false
	p.Ports = hysteria.NormalizePorts(p.Ports)
	return p.URI()
}

func profileConnKey(p hysteria.Profile) string {
	return connKey(p) + "\x00" + p.Via
}

// sameServers reports whether a and b are the same servers: the same
// connections, whatever their names and order (a panel may put the
// traffic left into every name).
func sameServers(a, b []hysteria.Profile) bool {
	set := func(ps []hysteria.Profile) []string {
		out := make([]string, 0, len(ps))
		for _, p := range ps {
			out = append(out, connKey(p))
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return len(a) > 0 && slices.Equal(set(a), set(b))
}

// endpointKey is host and port set (see connKey).
func endpointKey(p hysteria.Profile) string {
	if p.Balance != nil {
		return "xray-balance:" + p.Name
	}
	return strings.ToLower(p.Host) + ":" + hysteria.NormalizePorts(p.Ports)
}

// mergeSubscription replaces the profiles of subscription source in list
// with fresh, keeping IDs stable so rules keep pointing at the same
// server, and the user's local settings with them (keepLocal). Matching
// is one to one, most certain first: same connection parameters, then
// same host:ports, then same name. Unmatched old profiles are kept
// (marked Missing) when keep reports them in use and dropped otherwise.
// The subscription's profiles stay where the first of them was in the
// list.
func mergeSubscription(list []hysteria.Profile, source string, fresh []hysteria.Profile, keep func(id string) bool, newID func() string) ([]hysteria.Profile, MergeStats) {
	var st MergeStats
	var old []hysteria.Profile
	insertAt := -1
	var rest []hysteria.Profile
	for _, p := range list {
		if p.Source == source {
			if insertAt < 0 {
				insertAt = len(rest)
			}
			old = append(old, p)
		} else {
			rest = append(rest, p)
		}
	}
	if insertAt < 0 {
		insertAt = len(rest)
	}

	// Drop exact duplicates inside the new list.
	seen := map[string]bool{}
	var uniq []hysteria.Profile
	for _, p := range fresh {
		if k := connKey(p); !seen[k] {
			seen[k] = true
			uniq = append(uniq, p)
		}
	}
	fresh = uniq

	match := make([]int, len(fresh)) // index into old, -1 = new
	for i := range match {
		match[i] = -1
	}
	used := make([]bool, len(old))
	keys := []func(hysteria.Profile) string{connKey, endpointKey, func(p hysteria.Profile) string { return p.Name }}
	for _, key := range keys {
		// The old profiles not matched yet by their key, in list order:
		// each key is built once (a link per profile), not once per pair.
		byKey := map[string][]int{}
		for j, o := range old {
			if !used[j] {
				k := key(o)
				byKey[k] = append(byKey[k], j)
			}
		}
		for i, f := range fresh {
			if match[i] >= 0 {
				continue
			}
			k := key(f)
			if js := byKey[k]; len(js) > 0 {
				match[i], used[js[0]] = js[0], true
				byKey[k] = js[1:]
			}
		}
	}

	var subs []hysteria.Profile
	for i, f := range fresh {
		f.Source, f.Missing = source, false
		if j := match[i]; j >= 0 {
			f = keepLocal(f, old[j])
			f.ID = old[j].ID
			st.Updated++
		} else {
			f.ID = newID()
			st.Added++
		}
		subs = append(subs, f)
	}
	for j, o := range old {
		if used[j] {
			continue
		}
		if keep(o.ID) {
			o.Missing = true
			subs = append(subs, o)
			st.MissingKept++
		} else {
			st.Removed++
		}
	}
	out := make([]hysteria.Profile, 0, len(rest)+len(subs))
	out = append(out, rest[:insertAt]...)
	out = append(out, subs...)
	out = append(out, rest[insertAt:]...)
	return out, st
}

// keepLocal returns fresh with the settings a share link does not carry
// taken from old, the profile it replaces: speed, port hopping intervals,
// congestion, QUIC, fast open, CA file and IP pinning are set by the user
// in the editor, and an update must neither undo them nor restart the
// server's Hysteria over them. The rest is the subscription's data.
//
// The hop interval is the link's when it carries one (mportHopInt, which
// the parser takes only from 5 to 3600 seconds): the panel's value, and
// its corrections, replace the intervals set in the editor. A link
// without one keeps the server's, whoever set it.
//
// Of a VLESS server, or a server whose protocol changed, only IP pinning
// is the user's: the rest of the editor's Hysteria settings mean nothing
// to the other protocol.
func keepLocal(fresh, old hysteria.Profile) hysteria.Profile {
	fresh.Via = old.Via
	if fresh.Balance != nil || old.Balance != nil {
		return fresh
	}
	if fresh.Protocol != hysteria.ProtoHysteria2 || old.Protocol != hysteria.ProtoHysteria2 {
		fresh.PinServerIP = old.PinServerIP
		return fresh
	}
	hop := old.Hop
	if fresh.Hop != (hysteria.Hop{}) {
		hop = fresh.Hop
	}
	fresh.Bandwidth, fresh.Hop, fresh.Congestion, fresh.QUIC = old.Bandwidth, hop, old.Congestion, old.QUIC
	fresh.FastOpen, fresh.PinServerIP, fresh.TLS.CA = old.FastOpen, old.PinServerIP, old.TLS.CA
	if fresh.Obfs.Type == old.Obfs.Type && fresh.Obfs.MinPacketSize == 0 && fresh.Obfs.MaxPacketSize == 0 {
		fresh.Obfs.MinPacketSize, fresh.Obfs.MaxPacketSize = old.Obfs.MinPacketSize, old.Obfs.MaxPacketSize
	}
	return fresh
}
