package app

import (
	"github.com/lardan099/hyroute/internal/hysteria"
	"testing"
)

func TestRefreshGeckoSettings(t *testing.T) {
	old := hysteria.Profile{Obfs: hysteria.Obfs{Type: "gecko", MinPacketSize: 550, MaxPacketSize: 1050}, Hop: hysteria.Hop{Interval: "20s"}}
	fresh := hysteria.Profile{Obfs: hysteria.Obfs{Type: "gecko"}}
	if got := keepLocal(fresh, old); got.Obfs != old.Obfs || got.Hop != old.Hop {
		t.Fatal("implicit update lost local settings")
	}
	fresh.Obfs.MinPacketSize, fresh.Obfs.MaxPacketSize = 600, 1100
	fresh.Hop = hysteria.Hop{MinInterval: "5s", MaxInterval: "10s"}
	if got := keepLocal(fresh, old); got.Obfs != fresh.Obfs || got.Hop != fresh.Hop {
		t.Fatal("explicit subscription settings lost")
	}
}
