package app

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
)

// PeerState is one observation of a peer. It deliberately excludes keys.
type PeerState struct {
	Endpoint netip.AddrPort // Invalid when the peer has no endpoint.
	Received int64
}

type Dependencies struct {
	ReadPeer    func(PeerConfig) (PeerState, error)
	SetEndpoint func(PeerConfig, netip.AddrPort) error
	SendProbe   func(PeerConfig) error
	Resolve     func(ctx context.Context, host string) ([]netip.Addr, error)
	HasRoute    func(netip.AddrPort) bool
}

func Run(ctx context.Context, cfg Config) error {
	deps, err := systemDependencies()
	if err != nil {
		return err
	}
	RunWithDependencies(ctx, cfg, deps)
	return nil
}

// RunWithDependencies watches every peer independently until ctx is cancelled.
func RunWithDependencies(ctx context.Context, cfg Config, deps Dependencies) {
	var peers sync.WaitGroup
	for _, peer := range cfg.Peers {
		log := slog.With("interface", peer.Interface, "peer", peer.PublicKey.String())
		peers.Go(func() { watchPeer(ctx, peer, deps, log) })
	}
	peers.Wait()
}
