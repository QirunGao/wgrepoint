//go:build linux

package app

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Nothing has to listen on the probed port. 9 is the discard service.
const probePort = 9

func systemDependencies() (Dependencies, error) {
	return Dependencies{
		ReadPeer:    readPeer,
		SetEndpoint: setEndpoint,
		SendProbe:   sendProbe,
		Resolve:     resolve,
		HasRoute:    hasRoute,
	}, nil
}

// readPeer opens a client per call because a client created before the
// WireGuard module is loaded never sees the interfaces created later.
func readPeer(cfg PeerConfig) (PeerState, error) {
	client, err := wgctrl.New()
	if err != nil {
		return PeerState{}, fmt.Errorf("open WireGuard control: %w", err)
	}
	defer client.Close()
	device, err := client.Device(cfg.Interface)
	if err != nil {
		return PeerState{}, fmt.Errorf("read interface: %w", err)
	}

	var found *wgtypes.Peer
	var probeOwner wgtypes.Key
	longest := -1
	for i := range device.Peers {
		peer := &device.Peers[i]
		if peer.PublicKey == cfg.PublicKey {
			found = peer
		}
		for _, allowed := range peer.AllowedIPs {
			if bits, _ := allowed.Mask.Size(); bits > longest && allowed.Contains(cfg.ProbeAddress.AsSlice()) {
				longest, probeOwner = bits, peer.PublicKey
			}
		}
	}
	if found == nil {
		return PeerState{}, errors.New("peer is not configured on the interface")
	}
	// Without this check an unanswerable probe would make a working peer look dead.
	if longest < 0 || probeOwner != cfg.PublicKey {
		return PeerState{}, fmt.Errorf("probe_address %s is not in the AllowedIPs of the peer", cfg.ProbeAddress)
	}

	state := PeerState{Received: found.ReceiveBytes}
	if found.Endpoint != nil {
		endpoint := found.Endpoint.AddrPort()
		state.Endpoint = netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
	}
	return state, nil
}

func setEndpoint(cfg PeerConfig, endpoint netip.AddrPort) error {
	client, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("open WireGuard control: %w", err)
	}
	defer client.Close()
	err = client.ConfigureDevice(cfg.Interface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey:  cfg.PublicKey,
		UpdateOnly: true,
		Endpoint:   net.UDPAddrFromAddrPort(endpoint),
	}}})
	if err != nil {
		return fmt.Errorf("set endpoint %s: %w", endpoint, err)
	}
	return nil
}

// sendProbe sends one non-empty datagram through the tunnel. The peer has to
// answer with a passive keepalive, while an empty keepalive gets no answer.
func sendProbe(cfg PeerConfig) error {
	dialer := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		err := raw.Control(func(fd uintptr) {
			bindErr = unix.BindToDevice(int(fd), cfg.Interface)
		})
		return errors.Join(err, bindErr)
	}}
	target := netip.AddrPortFrom(cfg.ProbeAddress, probePort)
	conn, err := dialer.Dial("udp", target.String())
	if err != nil {
		return fmt.Errorf("open probe socket: %w", err)
	}
	defer conn.Close()
	// The kernel picks the destination as source only for its own addresses.
	if conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap() == cfg.ProbeAddress {
		return fmt.Errorf("probe_address %s belongs to this host", cfg.ProbeAddress)
	}
	if _, err := conn.Write([]byte{0}); err != nil {
		return fmt.Errorf("send probe: %w", err)
	}
	return nil
}
