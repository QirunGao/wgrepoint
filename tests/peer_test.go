package tests

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"wgrepoint/app"
)

const port = 51821

var (
	v6A = netip.MustParseAddr("2001:db8::1")
	v6B = netip.MustParseAddr("2001:db8::2")
	v4A = netip.MustParseAddr("192.0.2.1")
	v4B = netip.MustParseAddr("192.0.2.2")
)

func at(address netip.Addr) netip.AddrPort { return netip.AddrPortFrom(address, port) }

// tunnel imitates the kernel side of a WireGuard peer that is passive: it has
// no endpoint and no keepalive of its own and only answers what reaches it.
type tunnel struct {
	mu       sync.Mutex
	endpoint netip.AddrPort
	received int64
	missing  bool
	probeErr error

	dns       []netip.Addr
	dnsErr    error
	reachable []netip.Addr
	noRoute   []netip.Addr

	lookups int
	probes  int
	writes  []netip.AddrPort

	// lateFrom delivers one packet from this address right after each of the
	// next latePackets endpoint changes.
	lateFrom    netip.Addr
	latePackets int
}

// change applies fn while the daemon is running.
func (n *tunnel) change(fn func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	fn()
}

func (n *tunnel) deliver(from netip.AddrPort) {
	n.change(func() {
		n.endpoint = from
		n.received += 32
	})
}

func (n *tunnel) readPeer(app.PeerConfig) (app.PeerState, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.missing {
		return app.PeerState{}, errors.New("no such interface")
	}
	return app.PeerState{Endpoint: n.endpoint, Received: n.received}, nil
}

func (n *tunnel) setEndpoint(_ app.PeerConfig, endpoint netip.AddrPort) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.endpoint = endpoint
	n.writes = append(n.writes, endpoint)
	if n.latePackets > 0 {
		n.latePackets--
		from := at(n.lateFrom)
		time.AfterFunc(20*time.Millisecond, func() { n.deliver(from) })
	}
	return nil
}

func (n *tunnel) sendProbe(app.PeerConfig) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.probeErr != nil {
		return n.probeErr
	}
	n.probes++
	if from := n.endpoint; slices.Contains(n.reachable, from.Addr()) {
		time.AfterFunc(10*time.Second, func() { n.deliver(from) })
	}
	return nil
}

func (n *tunnel) resolve(context.Context, string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lookups++
	return n.dns, n.dnsErr
}

func (n *tunnel) hasRoute(address netip.AddrPort) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return !slices.Contains(n.noRoute, address.Addr())
}

func (n *tunnel) deps() app.Dependencies {
	return app.Dependencies{
		ReadPeer: n.readPeer, SetEndpoint: n.setEndpoint, SendProbe: n.sendProbe,
		Resolve: n.resolve, HasRoute: n.hasRoute,
	}
}

func (n *tunnel) expectEndpoint(t *testing.T, want netip.AddrPort) {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.endpoint != want {
		t.Fatalf("endpoint = %s, want %s (writes %v)", n.endpoint, want, n.writes)
	}
}

func (n *tunnel) expectWrites(t *testing.T, want ...netip.AddrPort) {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	if !slices.Equal(n.writes, want) {
		t.Fatalf("writes = %v, want %v", n.writes, want)
	}
}

func peerConfig(prefer string) app.PeerConfig {
	return app.PeerConfig{
		Interface: "wg-example", Host: "peer.example.com", Port: port, Prefer: prefer,
		ProbeAddress: netip.MustParseAddr("10.0.0.1"),
		StaleAfter:   180 * time.Second, ProbeTimeout: 20 * time.Second, UpgradeInterval: 6 * time.Hour,
	}
}

// withDaemon runs the daemon in fake time until scenario returns.
func withDaemon(t *testing.T, cfg app.Config, deps app.Dependencies, scenario func(t *testing.T, stop func())) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			app.RunWithDependencies(ctx, cfg, deps)
		}()
		stop := func() {
			cancel()
			<-done
		}
		defer stop()
		scenario(t, stop)
	})
}

func withPeer(t *testing.T, prefer string, n *tunnel, scenario func(t *testing.T, stop func())) {
	t.Helper()
	withDaemon(t, app.Config{Peers: []app.PeerConfig{peerConfig(prefer)}}, n.deps(), scenario)
}

func TestIdleHealthyTunnelIsLeftAlone(t *testing.T) {
	// The peer roamed to an address that is not in DNS.
	n := &tunnel{endpoint: at(v6B), dns: []netip.Addr{v6A, v4A}, reachable: []netip.Addr{v6B, v6A}}
	withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
		time.Sleep(48 * time.Hour)
		n.expectWrites(t)
		if n.lookups != 0 {
			t.Fatalf("lookups = %d, want 0", n.lookups)
		}
	})
}

func TestPeerAddressChanges(t *testing.T) {
	n := &tunnel{endpoint: at(v6A), dns: []netip.Addr{v6A}, reachable: []netip.Addr{v6A}}
	withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
		time.Sleep(time.Hour)
		n.change(func() { n.dns, n.reachable = []netip.Addr{v6B}, []netip.Addr{v6B} })
		time.Sleep(5 * time.Minute)
		n.expectEndpoint(t, at(v6B))
		n.change(func() { n.dns, n.reachable = []netip.Addr{v4B}, []netip.Addr{v4B} })
		time.Sleep(5 * time.Minute)
		n.expectEndpoint(t, at(v4B))
	})
}

func TestMissingEndpointIsRecoveredImmediately(t *testing.T) {
	n := &tunnel{dns: []netip.Addr{v4A, v6A}, reachable: []netip.Addr{v4A, v6A}}
	withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
		time.Sleep(time.Second)
		n.expectWrites(t, at(v6A))
	})
}

func TestSeveralDeadPreferredAddressesReachFallback(t *testing.T) {
	n := &tunnel{endpoint: at(v6A), dns: []netip.Addr{v6A, v6B, v4A}, reachable: []netip.Addr{v4A}}
	withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
		time.Sleep(2 * time.Minute)
		n.expectWrites(t, at(v6B), at(v4A))
	})
}

func TestFallsBackAndReturnsToPreferredFamily(t *testing.T) {
	n := &tunnel{endpoint: at(v6A), dns: []netip.Addr{v6A, v4A}, reachable: []netip.Addr{v6A, v4A}}
	withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
		time.Sleep(time.Hour)
		n.change(func() { n.reachable = []netip.Addr{v4A} })
		time.Sleep(5 * time.Minute)
		n.expectEndpoint(t, at(v4A))
		n.change(func() { n.reachable = []netip.Addr{v6A, v4A} })
		time.Sleep(5 * time.Hour)
		n.expectEndpoint(t, at(v4A))
		time.Sleep(70 * time.Minute)
		n.expectEndpoint(t, at(v6A))
		n.expectWrites(t, at(v4A), at(v6A))
	})
}

func TestFailedUpgradeIsUndoneAndDelayed(t *testing.T) {
	n := &tunnel{endpoint: at(v4A), dns: []netip.Addr{v6A, v4A}, reachable: []netip.Addr{v4A}}
	var changed []time.Time
	deps := n.deps()
	deps.SetEndpoint = func(cfg app.PeerConfig, endpoint netip.AddrPort) error {
		changed = append(changed, time.Now())
		return n.setEndpoint(cfg, endpoint)
	}
	cfg := app.Config{Peers: []app.PeerConfig{peerConfig("ipv6")}}
	withDaemon(t, cfg, deps, func(t *testing.T, _ func()) {
		time.Sleep(6*time.Hour + 10*time.Minute)
		n.expectWrites(t, at(v6A), at(v4A))
		if outage := changed[1].Sub(changed[0]); outage > 25*time.Second {
			t.Fatalf("restored after %s", outage)
		}
		time.Sleep(11 * time.Hour)
		n.expectWrites(t, at(v6A), at(v4A))
		time.Sleep(time.Hour + 10*time.Minute)
		n.expectWrites(t, at(v6A), at(v4A), at(v6A), at(v4A))
	})
}

func TestLatePacketDoesNotFailUpgrade(t *testing.T) {
	n := &tunnel{
		endpoint: at(v4A), dns: []netip.Addr{v6A, v4A}, reachable: []netip.Addr{v6A, v4A},
		lateFrom: v4A, latePackets: 1,
	}
	withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
		time.Sleep(6*time.Hour + 10*time.Minute)
		n.expectWrites(t, at(v6A), at(v6A))
		n.expectEndpoint(t, at(v6A))
	})
}

func TestTrafficOnOldPathIsNotUpgradeSuccess(t *testing.T) {
	n := &tunnel{
		endpoint: at(v4A), dns: []netip.Addr{v6A, v4A}, reachable: []netip.Addr{v4A},
		lateFrom: v4A, latePackets: 1000,
	}
	withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
		time.Sleep(6*time.Hour + 10*time.Minute)
		n.expectWrites(t, at(v6A), at(v6A), at(v6A), at(v6A))
		n.expectEndpoint(t, at(v4A))
	})
}

func TestShutdownDuringUpgradeRestoresEndpoint(t *testing.T) {
	n := &tunnel{endpoint: at(v4A), dns: []netip.Addr{v6A, v4A}, reachable: []netip.Addr{v4A}}
	withPeer(t, "ipv6", n, func(t *testing.T, stop func()) {
		for {
			time.Sleep(time.Second)
			if state, _ := n.readPeer(app.PeerConfig{}); state.Endpoint == at(v6A) {
				break
			}
		}
		stop()
		n.expectEndpoint(t, at(v4A))
	})
}

func TestFailedUpgradeRestoresEndpointRoamedDuringLookup(t *testing.T) {
	n := &tunnel{endpoint: at(v4A), dns: []netip.Addr{v6A, v4A}, reachable: []netip.Addr{v4A, v4B}}
	deps := n.deps()
	deps.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
		n.deliver(at(v4B))
		return n.resolve(ctx, host)
	}
	cfg := app.Config{Peers: []app.PeerConfig{peerConfig("ipv6")}}
	withDaemon(t, cfg, deps, func(t *testing.T, _ func()) {
		time.Sleep(6*time.Hour + 10*time.Minute)
		n.expectWrites(t, at(v6A), at(v4B))
	})
}

func TestLookupFailureKeepsEndpoint(t *testing.T) {
	n := &tunnel{endpoint: at(v6A), dnsErr: errors.New("server failure")}
	withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
		time.Sleep(time.Hour)
		n.expectWrites(t)
		if n.lookups < 50 || n.lookups > 70 {
			t.Fatalf("lookups = %d, want about one per minute", n.lookups)
		}
		n.change(func() { n.dns, n.dnsErr, n.reachable = []netip.Addr{v6B}, nil, []netip.Addr{v6B} })
		time.Sleep(2 * time.Minute)
		n.expectEndpoint(t, at(v6B))
	})
}

func TestPeerReturnsByItselfWhileDead(t *testing.T) {
	n := &tunnel{endpoint: at(v6A), dnsErr: errors.New("server failure")}
	withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
		time.Sleep(10 * time.Minute)
		n.change(func() { n.dns, n.dnsErr, n.reachable = []netip.Addr{v6A}, nil, []netip.Addr{v4B} })
		n.deliver(at(v4B))
		time.Sleep(time.Hour)
		n.expectWrites(t)
	})
}

func TestUnsendableProbeKeepsEndpoint(t *testing.T) {
	n := &tunnel{
		endpoint: at(v4A), dns: []netip.Addr{v6A}, reachable: []netip.Addr{v6A, v4A},
		probeErr: errors.New("network is down"),
	}
	withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
		time.Sleep(time.Hour)
		n.expectWrites(t)
	})
}

func TestRecreatedInterfaceStartsOver(t *testing.T) {
	n := &tunnel{endpoint: at(v6A), dns: []netip.Addr{v6A, v4A}, reachable: []netip.Addr{v6A}}
	withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
		time.Sleep(time.Hour)
		n.change(func() { n.missing = true })
		time.Sleep(time.Hour)
		n.change(func() { n.missing, n.endpoint, n.received = false, netip.AddrPort{}, 0 })
		time.Sleep(time.Minute)
		n.expectWrites(t, at(v6A))
	})
}

func TestSingleStackIsNotUpgraded(t *testing.T) {
	tests := map[string]*tunnel{
		"peer has no IPv6 record": {endpoint: at(v4A), dns: []netip.Addr{v4A}, reachable: []netip.Addr{v4A}},
		"host has no IPv6 route": {
			endpoint: at(v4A), dns: []netip.Addr{v6A, v4A}, reachable: []netip.Addr{v4A}, noRoute: []netip.Addr{v6A},
		},
	}
	for name, n := range tests {
		t.Run(name, func(t *testing.T) {
			withPeer(t, "ipv6", n, func(t *testing.T, _ func()) {
				time.Sleep(48 * time.Hour)
				n.expectWrites(t)
				if n.lookups != 7 {
					t.Fatalf("lookups = %d, want one per upgrade interval", n.lookups)
				}
			})
		})
	}
}

func TestIPv6OnlyRecoversWithIPv4Preference(t *testing.T) {
	n := &tunnel{endpoint: at(v6A), dns: []netip.Addr{v6B}, reachable: []netip.Addr{v6B}}
	withPeer(t, "ipv4", n, func(t *testing.T, _ func()) {
		time.Sleep(24 * time.Hour)
		n.expectWrites(t, at(v6B))
	})
}

func TestAnyPreferenceUsesResolverOrderAndNeverUpgrades(t *testing.T) {
	n := &tunnel{dns: []netip.Addr{v4A, v6A}, reachable: []netip.Addr{v4A, v6A}}
	withPeer(t, "any", n, func(t *testing.T, _ func()) {
		time.Sleep(48 * time.Hour)
		n.expectWrites(t, at(v4A))
	})
}

func TestPeersAreIndependent(t *testing.T) {
	first := &tunnel{endpoint: at(v6A), dnsErr: errors.New("server failure")}
	second := &tunnel{endpoint: at(v6A), dns: []netip.Addr{v6B, v4B}, reachable: []netip.Addr{v4B, v6B}}
	cfg := app.Config{Peers: []app.PeerConfig{peerConfig("ipv6"), peerConfig("ipv4")}}
	cfg.Peers[1].Interface, cfg.Peers[1].Host = "wg-other", "other.example.com"
	pick := func(other bool) *tunnel {
		if other {
			return second
		}
		return first
	}
	deps := app.Dependencies{
		ReadPeer: func(c app.PeerConfig) (app.PeerState, error) { return pick(c.Interface == "wg-other").readPeer(c) },
		SetEndpoint: func(c app.PeerConfig, e netip.AddrPort) error {
			return pick(c.Interface == "wg-other").setEndpoint(c, e)
		},
		SendProbe: func(c app.PeerConfig) error { return pick(c.Interface == "wg-other").sendProbe(c) },
		Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return pick(host == "other.example.com").resolve(ctx, host)
		},
		HasRoute: func(netip.AddrPort) bool { return true },
	}
	withDaemon(t, cfg, deps, func(t *testing.T, _ func()) {
		time.Sleep(time.Hour)
		first.expectWrites(t)
		second.expectWrites(t, at(v4B))
	})
}
