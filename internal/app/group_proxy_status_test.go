package app

import (
	"testing"

	"github.com/lardan099/hyroute/internal/groups"
	"github.com/lardan099/hyroute/internal/rules"
	"github.com/lardan099/hyroute/internal/store"
	"github.com/lardan099/hyroute/internal/tunnels"
)

func TestGroupMemberWithLocalProxyStatus(t *testing.T) {
	r := newLiveRig(t)
	c := r.c
	one, two, _ := servers(t, c)
	group := saveGroup(t, c, "Pool", groups.Failover, one, two)
	setRules(t, c, rules.Direct, "", curlRule(group))
	if _, err := c.SaveProxy(ProxyInput{LocalProxy: store.LocalProxy{Name: "local", Enabled: true, Port: 20000, Profile: one}}); err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect()
	r.runner(one).set(false)
	if s := c.Status(); s.State != "connected" || len(s.ProxiesDown) != 1 || s.Message != "" {
		t.Fatalf("working pool with failed proxy: %+v", s)
	}
	r.runner(one).reconnect()
	if s := c.Status(); s.State != "connected" || len(s.ProxiesDown) != 1 {
		t.Fatalf("member retry: %+v", s)
	}
	r.runner(two).set(false)
	if s := c.Status(); s.State != "tunnel-down" {
		t.Fatalf("unavailable pool: %+v", s)
	}
}

func TestGroupStatusDuringStartup(t *testing.T) {
	c, _ := newCtl(t)
	gs := groupStatus{used: []string{"g"}, members: map[string][]string{"g": {"one", "two"}}}
	s := Status{State: "connected", Tunnels: []tunnels.Status{{ID: "one", State: "connecting"}, {ID: "two", State: "connected"}}}
	var msgs []string
	c.groupsDownStatus(&s, gs, nil, &msgs)
	if s.State != "connected" {
		t.Fatal("a pending spare must not override a working member")
	}
	s.Tunnels[1].State = "failed"
	c.groupsDownStatus(&s, gs, nil, &msgs)
	if s.State != "connecting" {
		t.Fatal("no member ready yet")
	}
}
