package app

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lardan099/hyroute/internal/hysteria"
	"github.com/lardan099/hyroute/internal/tunnels"
	"github.com/lardan099/hyroute/internal/vless"
)

func TestSubscriptionBlackholeFallback(t *testing.T) {
	const blackhole = `{"tag":"deny","protocol":"blackhole"}`
	body := strings.Replace(balanceJSON, `"selector":`, `"fallbackTag":"deny","selector":`, 1)
	body = strings.Replace(body, `{"tag":"direct"`, blackhole+`,{"tag":"direct"`, 1)
	for _, both := range []bool{false, true} {
		raw := body
		if both {
			raw = strings.Replace(raw, `"rules":[`, `"rules":[{"type":"field","protocol":["bittorrent"],"outboundTag":"deny"},`, 1)
		}
		l, err := parseSubscription([]byte(raw))
		if err != nil || len(l.Profiles) != 2 || l.Profiles[0].Balance == nil {
			t.Fatalf("parse: %v %v", err, l.Errors)
		}
		b := l.Profiles[0].Balance
		if !b.BlockFallback || b.BlockBitTorrent != both {
			t.Fatal("independent block settings lost")
		}
		cfg, err := vless.BalanceConfig(*b, []netip.Addr{netip.MustParseAddr("192.0.2.1"), {}}, vless.Run{SOCKSListen: "127.0.0.1:32000", SOCKSUsername: "user", SOCKSPassword: "pass"})
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Outbounds []struct{ Tag, Protocol string }
			Routing   struct {
				Balancers []struct{ FallbackTag string }
				Rules     []json.RawMessage
			}
		}
		if err := json.Unmarshal(cfg, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Routing.Balancers) != 1 || got.Routing.Balancers[0].FallbackTag != "block" ||
			len(got.Outbounds) != 2 || got.Outbounds[1].Protocol != "blackhole" || got.Outbounds[1].Tag != "block" ||
			(len(got.Routing.Rules) == 2) != both {
			t.Fatal("incorrect runtime fallback")
		}
	}
	for _, bad := range []string{"direct", "node-a", "missing", "deny"} {
		raw := strings.Replace(body, `"fallbackTag":"deny"`, `"fallbackTag":"`+bad+`"`, 1)
		if bad == "deny" {
			raw = strings.Replace(raw, blackhole, blackhole+","+blackhole, 1)
		}
		l, err := parseSubscription([]byte(raw))
		if err != nil || len(l.Errors) != 1 || len(l.Profiles) != 1 || l.Profiles[0].Balance != nil {
			t.Fatalf("unsafe fallback %q", bad)
		}
	}
}

func TestSubscriptionPreferTunnelOnlyForHTTPS(t *testing.T) {
	c, _ := newCtl(t)
	m := &tunnels.Manager{Log: c.Log, New: func(hysteria.Profile, tunnels.Hooks) tunnels.Runner {
		return &ctlRunner{dialErr: errors.New("tunnel test dial")}
	}}
	m.Sync([]hysteria.Profile{{ID: "main", Name: "Test"}})
	defer m.StopAll()
	c.profiles.Active = "main"
	c.sess = endpointSession{fakeSession: &fakeSession{}, ep: m.Get("main")}
	original := directTransport
	directTransport = original.Clone()
	defer func() { directTransport.CloseIdleConnections(); directTransport = original }()
	var direct atomic.Int32
	directTransport.DialContext = func(context.Context, string, string) (net.Conn, error) {
		direct.Add(1)
		return nil, errors.New("direct test dial")
	}
	for _, scheme := range []string{"https", "http"} {
		req, err := http.NewRequest("GET", scheme+"://panel.example/private-token", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = c.requestSubscription(req, true)
		want := "tunnel test dial"
		if scheme == "http" {
			want = "direct test dial"
		}
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "private-token") {
			t.Fatalf("%s: %v", scheme, err)
		}
	}
	if direct.Load() != 1 {
		t.Fatal("unexpected direct attempt for the alternate HTTPS request")
	}
}
