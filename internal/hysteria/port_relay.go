package hysteria

import (
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"
)

func (h Hop) bounds() (time.Duration, time.Duration, error) {
	const fallback = 30 * time.Second
	fixed, _ := time.ParseDuration(h.Interval)
	lo, _ := time.ParseDuration(h.MinInterval)
	hi, _ := time.ParseDuration(h.MaxInterval)
	if fixed != 0 && (lo != 0 || hi != 0) {
		return 0, 0, errors.New("укажите один интервал смены портов или диапазон")
	}
	if lo == 0 && hi == 0 {
		if fixed == 0 {
			fixed = fallback
		}
		return fixed, fixed, nil
	}
	if lo == 0 {
		lo = hi
	}
	if hi == 0 {
		hi = lo
	}
	if lo > hi {
		return 0, 0, errors.New("минимальный интервал смены портов превышает максимальный")
	}
	return lo, hi, nil
}

// Only the outbound goroutine changes ports. The return path reports a
// matching source as a hint. Authentication remains in the Hysteria client.
type hopSchedule struct {
	ports                             []uint16
	lo, hi                            time.Duration
	current, previous, working, quiet uint16
	next, trial, retryAfter           time.Time
	earlyRetry                        bool
}

func (h *hopSchedule) pick(now time.Time) uint16 {
	i := rand.IntN(len(h.ports))
	for range h.ports {
		port := h.ports[i]
		if port != h.current && (port != h.quiet || !now.Before(h.retryAfter)) {
			return port
		}
		i = (i + 1) % len(h.ports)
	}
	return h.current
}

func (h *hopSchedule) use(port uint16, now time.Time) {
	if port != h.current {
		h.previous, h.current = h.current, port
		h.trial = now
	}
	delay := h.lo
	if h.hi > h.lo {
		delay += rand.N(h.hi - h.lo)
	}
	h.next = now.Add(delay)
}

func (h *hopSchedule) destination(now time.Time) uint16 {
	switch {
	case h.current == 0:
		h.use(h.pick(now), now)
	case h.working != 0 && h.current != h.working && now.Sub(h.trial) >= 1500*time.Millisecond:
		h.rollback(now)
	case h.working == 0 && !h.earlyRetry && now.Sub(h.trial) >= time.Second:
		h.earlyRetry = true
		h.use(h.pick(now), now)
	case !now.Before(h.next):
		h.use(h.pick(now), now)
	}
	return h.current
}

func (h *hopSchedule) rollback(now time.Time) {
	h.quiet, h.retryAfter = h.current, now.Add(30*time.Second)
	port := h.working
	if port == 0 || port == h.current {
		port = h.pick(now)
	}
	h.use(port, now)
}

// The external core still performs QUIC, Gecko and TLS. For
// multi-port profiles use a private loopback endpoint and a single outer
// UDP socket. This also keeps the NAT mapping stable across port changes.
type portRelay struct {
	local, remote *net.UDPConn
	server        netip.Addr
	mu            sync.Mutex
	client        netip.AddrPort
	hop           hopSchedule
	wg            sync.WaitGroup
}

func preparePortRelay(p *Profile, opts *RunOptions) (*portRelay, error) {
	// Respect the user's choice to let the child resolve unpinned names.
	if (runtime.GOOS != "windows" && runtime.GOOS != "darwin") || p.Via != "" || opts.UDPRelay != "" || (opts.ServerIP == "" && !p.HostIsIP()) {
		return nil, nil
	}
	ranges, err := ParsePorts(NormalizePorts(p.Ports))
	if err != nil {
		return nil, err
	}
	if len(ranges) == 1 && ranges[0].From == ranges[0].To {
		return nil, nil
	}
	target := opts.ServerIP
	if target == "" {
		target = p.Host
	}
	ip, err := netip.ParseAddr(target)
	if err != nil {
		return nil, err
	}
	lo, hi, err := p.Hop.bounds()
	if err != nil {
		return nil, err
	}
	r := &portRelay{server: ip.Unmap(), hop: hopSchedule{lo: lo, hi: hi}}
	for _, span := range ranges {
		for port := int(span.From); port <= int(span.To); port++ {
			r.hop.ports = append(r.hop.ports, uint16(port))
		}
	}
	r.local, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	network := "udp4"
	if r.server.Is6() {
		network = "udp6"
	}
	r.remote, err = net.ListenUDP(network, nil)
	if err != nil {
		r.local.Close()
		return nil, err
	}
	opts.UDPRelay = r.local.LocalAddr().String()
	p.Hop = Hop{}
	return r, nil
}

func (r *portRelay) close() {
	_ = r.local.Close()
	_ = r.remote.Close()
	r.wg.Wait()
}

func (r *portRelay) start(owns func(netip.AddrPort) bool, kick chan<- restart) {
	run := func(f func() error) {
		r.wg.Go(func() {
			if err := f(); err != nil && !errors.Is(err, net.ErrClosed) {
				select {
				case kick <- restart{ErrOther, "Ошибка сокета смены портов Hysteria"}:
				default:
				}
			}
		})
	}
	run(func() error { return r.upload(owns) })
	run(r.download)
}

func (r *portRelay) upload(owns func(netip.AddrPort) bool) error {
	var data [65535]byte
	var client netip.AddrPort
	for {
		n, from, err := r.local.ReadFromUDPAddrPort(data[:])
		if err != nil {
			return err
		}
		if n == 0 || !from.Addr().IsLoopback() {
			continue
		}
		if from != client {
			if !owns(from) {
				continue
			}
			client = from
		}
		now := time.Now()
		r.mu.Lock()
		r.client = client
		port := r.hop.destination(now)
		r.mu.Unlock()
		written, err := r.remote.WriteToUDPAddrPort(data[:n], netip.AddrPortFrom(r.server, port))
		if err != nil && written == 0 {
			r.mu.Lock()
			r.hop.rollback(now)
			other := r.hop.current
			r.mu.Unlock()
			if other != port {
				_, err = r.remote.WriteToUDPAddrPort(data[:n], netip.AddrPortFrom(r.server, other))
			}
		}
		if err != nil {
			return err
		}
	}
}

func (r *portRelay) download() error {
	var data [65535]byte
	for {
		n, from, err := r.remote.ReadFromUDPAddrPort(data[:])
		if err != nil {
			return err
		}
		if n == 0 || from.Addr() != r.server || from.Port() == 0 {
			continue
		}
		r.mu.Lock()
		valid := from.Port() == r.hop.current || from.Port() == r.hop.previous
		if from.Port() == r.hop.current {
			r.hop.working = r.hop.current
		}
		client := r.client
		r.mu.Unlock()
		if !valid || !client.IsValid() {
			continue
		}
		if _, err := r.local.WriteToUDPAddrPort(data[:n], client); err != nil {
			return err
		}
	}
}
