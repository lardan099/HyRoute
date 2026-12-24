package hysteria

import (
	"net"
	"os"
	"os/exec"
	"testing"
)

func TestRelayUDPOwnerDarwin(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	sender, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err := sender.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	local := sender.LocalAddr().(*net.UDPAddr).AddrPort()
	remote := listener.LocalAddr().(*net.UDPAddr).AddrPort()
	self := execProcess{cmd: &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}}
	other := execProcess{cmd: &exec.Cmd{Process: &os.Process{Pid: os.Getpid() + 1}}}
	if !self.ownsUDP(local, remote) || other.ownsUDP(local, remote) {
		t.Fatal("relay must only accept the owner of the source socket")
	}
	if self.ownsUDP(local, local) {
		t.Fatal("connected UDP socket accepted for the wrong destination")
	}
}
