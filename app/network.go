package app

import (
	"context"
	"net"
	"net/netip"
)

func resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// hasRoute asks the kernel by connecting a UDP socket, which sends nothing.
func hasRoute(address netip.AddrPort) bool {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(address))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
