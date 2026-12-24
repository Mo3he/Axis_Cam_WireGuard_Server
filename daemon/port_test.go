package main

import (
	"net"
	"net/netip"
	"testing"
)

// The server must not say that it runs when its port is taken: the WireGuard
// library forgets the port after a failed try, and a second try then opens any
// free port. That happened in about 1 of 200 starts, so this tries often.
func TestBusyPortIsAlwaysAnError(t *testing.T) {
	busy, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	port := busy.LocalAddr().(*net.UDPAddr).Port
	camera := func() (netip.Addr, error) { return netip.MustParseAddr("192.0.2.10"), nil }
	lan := func() (netip.Prefix, error) { return netip.MustParsePrefix("192.0.2.0/24"), nil }
	wrong := 0
	const tries = 2000
	for range tries {
		s := &server{cfg: &config{Enabled: true, ListenPort: port, MTU: 1420, Address: netip.MustParsePrefix("10.66.0.1/24")}}
		if err := s.start([32]byte{1}, nil, camera, lan); err == nil {
			wrong++
			s.stop()
		}
	}
	if wrong > 0 {
		t.Fatalf("%d of %d starts on a busy port were reported as running", wrong, tries)
	}
}
