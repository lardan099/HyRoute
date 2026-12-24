//go:build !windows && !darwin

package hysteria

import "net/netip"

// Only Windows and macOS use the local port relay.
func (execProcess) ownsUDP(netip.AddrPort, netip.AddrPort) bool { return false }
