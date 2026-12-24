package hysteria

import (
	"net/netip"
	"runtime"
	"testing"
	"time"
)

func TestHopScheduleRecovery(t *testing.T) {
	now := time.Now()
	h := hopSchedule{ports: []uint16{443, 65535}, lo: 5 * time.Second, hi: 5 * time.Second}
	a := h.destination(now)
	b := h.destination(now.Add(time.Second))
	if a == b || h.destination(now.Add(2*time.Second)) != b {
		t.Fatal("early retry must switch once")
	}
	h.working = b
	if h.destination(now.Add(6*time.Second)) != a {
		t.Fatal("no hop")
	}
	if h.destination(now.Add(7499*time.Millisecond)) != a {
		t.Fatal("premature rollback")
	}
	if h.destination(now.Add(7500*time.Millisecond)) != b {
		t.Fatal("no rollback")
	}
	for i := 1; i < 6; i++ {
		if h.destination(now.Add(7500*time.Millisecond+time.Duration(i)*5*time.Second)) != b {
			t.Fatal("quiet port reused")
		}
	}
	if h.destination(now.Add(37500*time.Millisecond)) != a {
		t.Fatal("quiet port was not retried")
	}
	h.working = a
	if h.destination(now.Add(40*time.Second)) != a {
		t.Fatal("healthy port rolled back")
	}
}

func TestHopValidationAndGecko(t *testing.T) {
	for _, hop := range []Hop{{Interval: "5s", MinInterval: "6s"}, {MinInterval: "15s", MaxInterval: "10s"}} {
		p := Profile{Host: "host.test", Ports: "443,444", Hop: hop}
		if p.Validate() == nil {
			t.Fatalf("invalid interval accepted: %+v", hop)
		}
	}
	for _, sizes := range [][2]int{{-1, 200}, {800, 500}, {512, 2049}, {0, 100}} {
		p := Profile{Host: "host.test", Ports: "443", Obfs: Obfs{Type: "gecko", Password: "test", MinPacketSize: sizes[0], MaxPacketSize: sizes[1]}}
		if p.Validate() == nil {
			t.Fatalf("invalid packet sizes accepted: %v", sizes)
		}
	}
}

func TestPortRelayConfig(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		t.Skip("requires UDP owner lookup")
	}
	for _, host := range []string{"gecko.test", "192.0.2.1"} {
		for _, sni := range []string{"", "preserve.test"} {
			p := Profile{Host: host, Ports: "443,443,65534-65535", TLS: TLS{SNI: sni, PinSHA256: "pin"}, Hop: Hop{Interval: "10s"}}
			opts := RunOptions{ServerIP: "192.0.2.1"}
			r, err := preparePortRelay(&p, &opts)
			if err != nil || r == nil {
				t.Fatalf("create: %v", err)
			}
			defer r.close()
			dest, parseErr := netip.ParseAddrPort(opts.UDPRelay)
			if len(r.hop.ports) != 3 || r.hop.ports[2] != 65535 || r.server != netip.MustParseAddr("192.0.2.1") ||
				parseErr != nil || !dest.Addr().IsLoopback() || opts.ServerIP != "192.0.2.1" || p.TLS.SNI != sni || p.TLS.PinSHA256 != "pin" || p.TLS.Insecure || p.Hop != (Hop{}) {
				t.Fatal("routing or TLS configuration changed unexpectedly")
			}
		}
	}
	for _, p := range []Profile{{Host: "192.0.2.1", Ports: "443,443"}, {Host: "host.test", Ports: "443,5000-6000"}} {
		if r, err := preparePortRelay(&p, &RunOptions{}); err != nil || r != nil {
			t.Fatal("unexpected relay")
		}
	}
}
