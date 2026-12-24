package hysteria

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/socks5"
)

// Opt in with an absolute path to the distribution's Hysteria binary.
// The server, port forwarders and test destinations all bind to loopback.
func TestBundledGecko(t *testing.T) {
	exe := os.Getenv("HYROUTE_TEST_HYSTERIA")
	if exe == "" {
		t.Skip("set HYROUTE_TEST_HYSTERIA to run the bundled core")
	}
	if !filepath.IsAbs(exe) {
		t.Fatal("expected absolute executable path")
	}
	dir := t.TempDir()
	data := bytes.Repeat([]byte("hyroute-gecko"), 4096)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(data) }))
	defer web.Close()
	fixture := httptest.NewTLSServer(nil)
	cert := fixture.TLS.Certificates[0]
	name := fixture.Certificate().DNSNames[0]
	fixture.Close()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	crt := write("local.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	priv := write("local.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	listen := func(t *testing.T) *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	tmp := listen(t)
	server := tmp.LocalAddr().(*net.UDPAddr).AddrPort()
	tmp.Close()
	cfg := write("server.yaml", []byte(fmt.Sprintf(`listen: %s
tls:
  cert: '%s'
  key: '%s'
auth:
  type: password
  password: test-auth
obfs:
  type: gecko
  gecko:
    password: test-mask
acl:
  inline:
    - direct(127.0.0.1)
    - reject(all)
`, server, crt, priv)))
	var log bytes.Buffer
	child, err := StartChild(exe, []string{"server", "-c", cfg}, append(os.Environ(), "HYSTERIA_DISABLE_UPDATE_CHECK=1", "HYSTERIA_LOG_FORMAT=json"), &log)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = child.Kill()
		_ = child.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	time.Sleep(300 * time.Millisecond)
	echo := listen(t)
	go func() {
		var b [4096]byte
		for {
			n, from, err := echo.ReadFromUDPAddrPort(b[:])
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDPAddrPort(b[:n], from)
		}
	}()
	for _, scenario := range []string{"single", "single-fm", "single-loss", "single-ipv6", "pool", "hopping", "silent-first", "silent-next", "xray-fm"} {
		t.Run(scenario, func(t *testing.T) {
			single := scenario == "single" || scenario == "single-fm" || scenario == "single-loss" || scenario == "single-ipv6"
			var first, dropped, seen atomic.Uint32
			var source atomic.Uint32
			var changed atomic.Bool
			// A single upstream socket emulates the server's port redirection.
			up := listen(t)
			type path struct {
				socket *net.UDPConn
				client netip.AddrPort
			}
			var route atomic.Pointer[path]
			go func() {
				var b [65535]byte
				for {
					n, from, err := up.ReadFromUDPAddrPort(b[:])
					if err != nil {
						return
					}
					if p := route.Load(); from == server && p != nil {
						_, _ = p.socket.WriteToUDPAddrPort(b[:n], p.client)
					}
				}
			}()
			front := func(mask uint32) uint16 {
				var c *net.UDPConn
				if scenario == "single-ipv6" {
					v6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = v6.Close() })
					c = v6
				} else {
					c = listen(t)
				}
				port := c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
				go func() {
					var b [65535]byte
					for {
						n, from, err := c.ReadFromUDPAddrPort(b[:])
						if err != nil {
							return
						}
						first.CompareAndSwap(0, mask)
						source.CompareAndSwap(0, uint32(from.Port()))
						if uint32(from.Port()) != source.Load() {
							changed.Store(true)
						}
						seen.Or(mask)
						if scenario == "single-loss" && dropped.CompareAndSwap(0, 1) {
							continue
						}
						if scenario == "silent-first" && first.Load() == mask || scenario == "silent-next" && first.Load() != mask {
							dropped.Add(1)
							continue
						}
						route.Store(&path{c, from})
						_, _ = up.WriteToUDPAddrPort(b[:n], server)
					}
				}()
				return port
			}
			a := front(1)
			var b uint16
			hop := ""
			if scenario == "pool" {
				// Observe the destination separately from the source socket.
				// A native hopper can replace the source socket or choose the
				// same port twice. The relay must keep its source port stable.
				hop = fmt.Sprintf("&mportHopInt=5&mport=%d", a)
				for i := 1; i < 32; i++ {
					hop += fmt.Sprintf(",%d", front(1<<i))
				}
			} else if !single {
				b = front(2)
				hop = fmt.Sprintf("&mport=%d,%d&mportHopInt=5", a, b)
			}
			host := "127.0.0.1"
			if scenario == "single-ipv6" {
				host = "[::1]"
			}
			raw := fmt.Sprintf("hy2://test-auth@%s:%d?obfs=gecko&obfs-password=test-mask&pinSHA256=%x%s", host, a, sha256.Sum256(cert.Certificate[0]), hop)
			if scenario == "single-fm" {
				mask := `{"udp":[{"type":"salamander","settings":{"packetSize":"600-1100","password":"test-mask"}}]}`
				raw = fmt.Sprintf("hy2://test-auth@%s:%d?fm=%s&pcs=%x", name, a, url.QueryEscape(mask), sha256.Sum256(cert.Certificate[0]))
			}
			if scenario == "xray-fm" {
				mask := fmt.Sprintf(`{"udp":[{"type":"salamander","settings":{"packetSize":"600-1100","password":"test-mask"}},{"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":"%d,%d","interval":5}}]}`, a, b)
				raw = fmt.Sprintf("hy2://test-auth@%s:443?fm=%s&pcs=%x", name, url.QueryEscape(mask), sha256.Sum256(cert.Certificate[0]))
			}
			p, warnings, err := ParseURI(raw)
			if err != nil {
				t.Fatal(err)
			}
			if len(warnings) != 0 || p.Obfs.Type != "gecko" {
				t.Fatal("unexpected mask or link warning", warnings)
			}
			s := &Supervisor{Profile: p, Exe: exe, RunDir: t.TempDir()}
			s.Resolve = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			start := time.Now()
			if err := s.Start(); err != nil {
				t.Fatal(err)
			}
			defer s.Stop()
			defer func() {
				t.Logf("elapsed=%v, observed=%02b, dropped=%d, restarts=%d", time.Since(start), seen.Load(), dropped.Load(), s.Status().Restarts)
			}()
			for !s.Available() {
				if st := s.Status(); st.State == Failed || time.Since(start) > 4500*time.Millisecond {
					t.Fatalf("startup: %s %s", st.State, st.Message)
				}
				time.Sleep(20 * time.Millisecond)
			}
			client := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return s.Dial(ctx, socks5.AddrFromAddrPort(netip.MustParseAddrPort(addr)))
			}}}
			check := func() {
				t.Helper()
				resp, err := client.Get(web.URL)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || !bytes.Equal(body, data) {
					t.Fatalf("HTTP %d bytes: %v", len(body), err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				assoc, err := s.UDPAssociate(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer assoc.Close()
				stop := context.AfterFunc(ctx, func() { _ = assoc.Close() })
				defer stop()
				for _, size := range []int{32, 512, 1200, 1400} {
					dst := socks5.AddrFromAddrPort(echo.LocalAddr().(*net.UDPAddr).AddrPort())
					if err := assoc.WriteTo(data[:size], dst); err != nil {
						t.Fatal(err)
					}
					var buf [2048]byte
					n, _, err := assoc.ReadFrom(buf[:])
					if err != nil || n != size || !bytes.Equal(buf[:n], data[:size]) {
						t.Fatalf("UDP %d bytes: got %d, %v", size, n, err)
					}
				}
			}
			check()
			if scenario == "pool" {
				for i := 0; i < 5 && bits.OnesCount32(seen.Load()) < 2; i++ {
					time.Sleep(5200 * time.Millisecond)
					check()
				}
				if bits.OnesCount32(seen.Load()) < 2 {
					t.Fatal("no destination port change after five intervals")
				}
				t.Logf("distinct destination ports=%d, source port changed=%v", bits.OnesCount32(seen.Load()), changed.Load())
			}
			if scenario == "hopping" || scenario == "silent-next" || scenario == "xray-fm" {
				time.Sleep(5200 * time.Millisecond)
				after := time.Now()
				check()
				t.Logf("HTTP + UDP after hop: %s", time.Since(after))
			}
			if changed.Load() {
				t.Fatal("outer socket changed")
			}
			if (scenario == "silent-first" || scenario == "silent-next" || scenario == "single-loss") && dropped.Load() == 0 {
				t.Fatal("no loss exercised")
			}
			if !single && scenario != "pool" && seen.Load() != 3 {
				t.Fatal("second port not used")
			}
			if s.Status().Restarts != 0 {
				t.Fatal("core restarted")
			}
		})
	}
}
