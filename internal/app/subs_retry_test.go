package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestSubscriptionRetryDelay(t *testing.T) {
	now := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	for header, want := range map[string]time.Duration{
		"": time.Second, "bad": time.Second, "0": 0, "5": 5 * time.Second,
		"6": -1, "18446744073709551616": -1,
		now.Add(3 * time.Second).Format(http.TimeFormat): 3 * time.Second,
		now.Add(-time.Hour).Format(http.TimeFormat):      0,
		now.Add(time.Hour).Format(http.TimeFormat):       -1,
	} {
		if got := subRetryDelay(header, now); got != want {
			t.Errorf("%q: got %v, want %v", header, got, want)
		}
	}
}

func TestSubscriptionRetry503(t *testing.T) {
	c, _ := newCtl(t)
	c.Version = "v1.2.3"
	c.Device = func(string) DeviceInfo { return DeviceInfo{HWID: "device", OS: "Windows"} }
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Header.Get("X-Hwid") != "device" || r.Header.Get("X-Device-Os") != "Windows" ||
			r.URL.Path != "/secret" || r.Header.Get("Accept") != "text/plain, */*" {
			t.Error("request lost device or subscription details")
		}
		if r.UserAgent() == "v2rayN/HyRoute-v1.2.3 HyRoute/v1.2.3" && (n == 2 || n == 4) {
			w.Header().Set("Profile-Title", "Test")
			fmt.Fprintln(w, "hy2://a@one.example:443#ONE")
			return
		}
		w.Header().Set("Retry-After", "0")
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	defer s.Close()
	orig := directTransport
	directTransport = s.Client().Transport.(*http.Transport).Clone()
	defer func() { directTransport.CloseIdleConnections(); directTransport = orig }()

	p, err := c.PreviewSubscription(s.URL + "/secret")
	if err != nil || p.Count != 1 || p.Title != "Test" || calls.Load() != 2 {
		t.Fatalf("preview: %v, calls %d", err, calls.Load())
	}
	sub, err := c.AddSubscription(SubInput{Token: p.Token, Enabled: true, Interval: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	id := c.Profiles()[0].ID
	if _, err := c.UpdateSubscription(sub.ID); err != nil || calls.Load() != 4 {
		t.Fatalf("update: %v, calls %d", err, calls.Load())
	}
	_, err = c.UpdateSubscription(sub.ID)
	if err == nil || !strings.Contains(err.Error(), "503") || strings.Contains(err.Error(), "secret") ||
		calls.Load() != 6 || len(c.Profiles()) != 1 || c.Profiles()[0].ID != id {
		t.Fatalf("persistent 503: %v, calls %d", err, calls.Load())
	}
}

func TestSubscriptionRetryConnectionClosed(t *testing.T) {
	for _, err := range []error{io.ErrUnexpectedEOF, syscall.ECONNRESET, syscall.Errno(10054), syscall.Errno(10053)} {
		if !subConnectionClosed(&net.OpError{Op: "read", Err: err}) {
			t.Errorf("missed %v", err)
		}
	}
	if subConnectionClosed(context.Canceled) || subConnectionClosed(syscall.ECONNREFUSED) {
		t.Fatal("cancellation and connection refusal are not early closes")
	}
	c, _ := newCtl(t)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "hy2://a@one.example:443#ONE")
	}))
	defer s.Close()
	orig := directTransport
	directTransport = s.Client().Transport.(*http.Transport).Clone()
	defer func() { directTransport.CloseIdleConnections(); directTransport = orig }()
	var calls atomic.Int32
	d := &net.Dialer{}
	directTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			return nil, io.EOF
		}
		return d.DialContext(ctx, network, addr)
	}
	p, err := c.PreviewSubscription(s.URL)
	if err != nil || p.Count != 1 || calls.Load() != 2 {
		t.Fatalf("preview: %v, dials %d", err, calls.Load())
	}
}

func TestSubscriptionNoRetry(t *testing.T) {
	c, _ := newCtl(t)
	for _, tt := range []struct {
		https bool
		code  int
		after string
	}{
		{false, 503, ""}, {true, 403, ""}, {true, 429, ""}, {true, 503, "60"},
	} {
		var calls atomic.Int32
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", tt.after)
			w.WriteHeader(tt.code)
		})
		start := httptest.NewServer
		if tt.https {
			start = httptest.NewTLSServer
		}
		s := start(handler)
		orig := directTransport
		directTransport = s.Client().Transport.(*http.Transport).Clone()
		_, err := c.httpFetch(t.Context(), s.URL)
		directTransport.CloseIdleConnections()
		directTransport = orig
		s.Close()
		if err == nil || calls.Load() != 1 {
			t.Errorf("%+v: %v, calls %d", tt, err, calls.Load())
		}
	}
}
