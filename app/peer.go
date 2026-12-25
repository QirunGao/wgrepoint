package app

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"time"
)

const (
	pollInterval      = 5 * time.Second
	trialPollInterval = time.Second
	resolveTimeout    = 15 * time.Second

	minRetryDelay = 10 * time.Second
	maxRetryDelay = time.Minute

	// Failed upgrades double the interval up to this multiple.
	maxUpgradeBackoff = 4

	// A packet already in flight on the old path makes the kernel roam back.
	maxReapplies = 3
)

// errPeerReset means the interface was recreated while an endpoint was on trial.
var errPeerReset = errors.New("peer was reset")

// peerHistory holds what a single observation of the kernel cannot tell.
type peerHistory struct {
	observed bool
	received int64
	aliveAt  time.Time // Zero until received bytes prove the tunnel works.

	retryAt    time.Time
	retryDelay time.Duration // Nonzero while the peer is considered dead.

	upgradeAt    time.Time // Zero while no upgrade is wanted.
	upgradeDelay time.Duration

	problem string // Last logged problem, to report a lasting one only once.
}

func watchPeer(ctx context.Context, cfg PeerConfig, deps Dependencies, log *slog.Logger) {
	var history peerHistory
	for {
		checkPeer(ctx, cfg, deps, log, &history)
		if !sleep(ctx, pollInterval) {
			return
		}
	}
}

func checkPeer(ctx context.Context, cfg PeerConfig, deps Dependencies, log *slog.Logger, history *peerHistory) {
	state, err := deps.ReadPeer(cfg)
	if err != nil {
		*history = peerHistory{problem: history.problem}
		reportProblem(log, history, "peer unavailable, waiting", err)
		return
	}
	if !history.observed || state.Received < history.received {
		*history = peerHistory{observed: true, received: state.Received}
		log.Info("watching peer", "endpoint", state.Endpoint)
	}
	if state.Received > history.received {
		if history.retryDelay != 0 {
			log.Info("peer is alive again", "endpoint", state.Endpoint)
		}
		history.received = state.Received
		markAlive(history)
	}

	if !history.aliveAt.IsZero() && time.Since(history.aliveAt) < cfg.StaleAfter {
		upgradeWhenDue(ctx, cfg, state.Endpoint, deps, log, history)
		return
	}
	recoverWhenDue(ctx, cfg, state, deps, log, history)
}

// recoverWhenDue probes a silent peer and replaces its endpoint only if the
// probe was sent and stayed unanswered.
func recoverWhenDue(ctx context.Context, cfg PeerConfig, state PeerState, deps Dependencies, log *slog.Logger, history *peerHistory) {
	if time.Now().Before(history.retryAt) {
		return
	}
	if history.retryDelay == 0 {
		if state.Endpoint.IsValid() {
			alive, err := tryEndpoint(ctx, cfg, state.Endpoint, false, deps)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				reportProblem(log, history, "cannot probe peer, keeping its endpoint", err)
				return
			}
			if alive {
				markAlive(history)
				return
			}
		}
		log.Warn("peer is dead, looking for a working endpoint", "endpoint", state.Endpoint)
	}

	endpoint, err := findEndpoint(ctx, cfg, state.Received, deps, log)
	if ctx.Err() != nil {
		return
	}
	if err == nil {
		log.Info("peer recovered", "endpoint", endpoint)
		markAlive(history)
		history.upgradeAt = time.Time{} // Preferred addresses were tried just now.
		return
	}
	history.retryDelay = min(max(2*history.retryDelay, minRetryDelay), maxRetryDelay)
	history.retryAt = time.Now().Add(history.retryDelay)
	log.Warn("recovery failed", "error", err, "retry_in", history.retryDelay)
}

// findEndpoint tries every usable address once and returns the endpoint of the
// tunnel when it works. A failed lookup leaves the current endpoint in place.
func findEndpoint(ctx context.Context, cfg PeerConfig, received int64, deps Dependencies, log *slog.Logger) (netip.AddrPort, error) {
	candidates, err := resolveCandidates(ctx, cfg, deps)
	if err != nil {
		return netip.AddrPort{}, err
	}
	// The lookup can take long enough for the peer to come back by itself.
	state, err := deps.ReadPeer(cfg)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if state.Received > received {
		return state.Endpoint, nil
	}
	for _, candidate := range candidates {
		log.Info("trying endpoint", "endpoint", candidate)
		alive, err := tryEndpoint(ctx, cfg, candidate, false, deps)
		if err != nil {
			return netip.AddrPort{}, err
		}
		if alive {
			return candidate, nil
		}
	}
	return netip.AddrPort{}, errors.New("no usable address of the peer answered")
}

// upgradeWhenDue moves a healthy peer back to the preferred address family.
func upgradeWhenDue(ctx context.Context, cfg PeerConfig, current netip.AddrPort, deps Dependencies, log *slog.Logger, history *peerHistory) {
	if !current.IsValid() || cfg.Prefer == PreferAny || isPreferred(current.Addr(), cfg.Prefer) {
		history.upgradeAt = time.Time{}
		return
	}
	if history.upgradeAt.IsZero() {
		history.upgradeDelay = cfg.UpgradeInterval
		history.upgradeAt = time.Now().Add(history.upgradeDelay)
		return
	}
	if time.Now().Before(history.upgradeAt) {
		return
	}

	candidates, err := resolveCandidates(ctx, cfg, deps)
	if err != nil {
		log.Warn("cannot look up preferred endpoint", "error", err)
	}
	attempted := false
	for _, candidate := range candidates {
		if !isPreferred(candidate.Addr(), cfg.Prefer) {
			continue
		}
		attempted = true
		log.Info("trying preferred endpoint", "endpoint", candidate)
		upgraded, err := tryUpgrade(ctx, cfg, candidate, deps, log)
		if ctx.Err() != nil {
			return
		}
		if upgraded {
			log.Info("switched to preferred endpoint", "endpoint", candidate)
			markAlive(history)
			history.upgradeAt = time.Time{}
			return
		}
		if err != nil {
			log.Warn("preferred endpoint attempt aborted", "endpoint", candidate, "error", err)
			break
		}
		log.Info("preferred endpoint did not work", "endpoint", candidate)
	}
	if attempted {
		history.upgradeDelay = min(2*history.upgradeDelay, maxUpgradeBackoff*cfg.UpgradeInterval)
	}
	history.upgradeAt = time.Now().Add(history.upgradeDelay)
}

// tryUpgrade restores the endpoint in use before the attempt unless candidate
// works. This includes cancellation, so that shutdown never leaves an unproven
// endpoint.
func tryUpgrade(ctx context.Context, cfg PeerConfig, candidate netip.AddrPort, deps Dependencies, log *slog.Logger) (bool, error) {
	// The peer may have roamed during the lookup or an earlier attempt.
	before, err := deps.ReadPeer(cfg)
	if err != nil {
		return false, err
	}
	upgraded, err := tryEndpoint(ctx, cfg, candidate, true, deps)
	if upgraded || errors.Is(err, errPeerReset) {
		return upgraded, err
	}
	state, readErr := deps.ReadPeer(cfg)
	if readErr != nil {
		return false, errors.Join(err, readErr)
	}
	if state.Endpoint != candidate {
		return false, err // The peer already roamed to a path that works.
	}
	if setErr := deps.SetEndpoint(cfg, before.Endpoint); setErr != nil {
		return false, errors.Join(err, setErr)
	}
	// The peer may have followed the attempt. It returns on the next packet.
	if probeErr := deps.SendProbe(cfg); probeErr != nil {
		log.Warn("cannot probe restored endpoint", "endpoint", before.Endpoint, "error", probeErr)
	}
	return false, err
}

// tryEndpoint applies candidate, probes the peer and reports whether bytes
// arrived within the probe timeout. With pinned set, only bytes that leave the
// peer on candidate count. Otherwise any path the peer chose is a success.
func tryEndpoint(ctx context.Context, cfg PeerConfig, candidate netip.AddrPort, pinned bool, deps Dependencies) (bool, error) {
	deadline := time.Now().Add(cfg.ProbeTimeout)
	baseline, err := applyAndProbe(cfg, candidate, deps)
	if err != nil {
		return false, err
	}
	for reapplies := 0; time.Now().Before(deadline); {
		if !sleep(ctx, trialPollInterval) {
			return false, ctx.Err()
		}
		state, err := deps.ReadPeer(cfg)
		if err != nil {
			return false, err
		}
		if state.Received < baseline {
			return false, errPeerReset
		}
		if pinned && state.Endpoint != candidate {
			if reapplies == maxReapplies {
				return false, nil
			}
			reapplies++
			if baseline, err = applyAndProbe(cfg, candidate, deps); err != nil {
				return false, err
			}
			continue
		}
		if state.Received > baseline {
			return true, nil
		}
	}
	return false, nil
}

// applyAndProbe returns the received byte count from which progress is measured.
func applyAndProbe(cfg PeerConfig, candidate netip.AddrPort, deps Dependencies) (int64, error) {
	state, err := deps.ReadPeer(cfg)
	if err != nil {
		return 0, err
	}
	if state.Endpoint != candidate {
		if err := deps.SetEndpoint(cfg, candidate); err != nil {
			return 0, err
		}
		// Bytes received before the change say nothing about candidate.
		if state, err = deps.ReadPeer(cfg); err != nil {
			return 0, err
		}
	}
	return state.Received, deps.SendProbe(cfg)
}

// resolveCandidates returns the addresses this host has a route to, preferred
// family first, otherwise in resolver order.
func resolveCandidates(ctx context.Context, cfg PeerConfig, deps Dependencies) ([]netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	addresses, err := deps.Resolve(ctx, cfg.Host)
	if err != nil {
		return nil, err
	}
	var preferred, others []netip.AddrPort
	for _, address := range addresses {
		candidate := netip.AddrPortFrom(address.Unmap(), cfg.Port)
		if !deps.HasRoute(candidate) {
			continue
		}
		if isPreferred(candidate.Addr(), cfg.Prefer) {
			preferred = append(preferred, candidate)
		} else {
			others = append(others, candidate)
		}
	}
	return append(preferred, others...), nil
}

func isPreferred(address netip.Addr, prefer string) bool {
	return prefer == PreferIPv6 && address.Is6() || prefer == PreferIPv4 && address.Is4()
}

func markAlive(history *peerHistory) {
	history.aliveAt = time.Now()
	history.retryAt = time.Time{}
	history.retryDelay = 0
	history.problem = ""
}

func reportProblem(log *slog.Logger, history *peerHistory, message string, err error) {
	if text := message + ": " + err.Error(); text != history.problem {
		history.problem = text
		log.Warn(message, "error", err)
	}
}

// sleep reports false when ctx ends first.
func sleep(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
