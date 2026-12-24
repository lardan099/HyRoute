package hysteria

import (
	"net/netip"

	"github.com/lardan099/hyroute/internal/attrib"
	"golang.org/x/sys/unix"
)

// Check the child's UDP socket before accepting its first loopback packet.
// Match both endpoints for connected sockets and reject ambiguous bindings.
func (p execProcess) ownsUDP(local, remote netip.AddrPort) bool {
	pid, ok := attrib.LookupOwner(unix.IPPROTO_UDP, local, remote)
	return ok && pid == uint32(p.cmd.Process.Pid)
}
