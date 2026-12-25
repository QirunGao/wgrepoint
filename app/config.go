package app

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/BurntSushi/toml"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	PreferIPv6 = "ipv6"
	PreferIPv4 = "ipv4"
	PreferAny  = "any"
)

const (
	defaultStaleAfter      = 180 * time.Second
	defaultProbeTimeout    = 20 * time.Second
	defaultUpgradeInterval = 6 * time.Hour

	// A passive peer answers a probe with a keepalive after 10 seconds.
	minProbeTimeout    = 15 * time.Second
	minUpgradeInterval = time.Minute

	maxInterfaceNameLength = 15
)

type rawConfig struct {
	Peers   []rawPeerConfig `toml:"peers"`
	Logging LoggingConfig   `toml:"logging"`
}

// Durations are pointers so that an explicit zero is rejected, not defaulted.
type rawPeerConfig struct {
	Interface       string         `toml:"interface"`
	PublicKey       string         `toml:"public_key"`
	Endpoint        string         `toml:"endpoint"`
	Prefer          string         `toml:"prefer"`
	ProbeAddress    string         `toml:"probe_address"`
	StaleAfter      *time.Duration `toml:"stale_after"`
	ProbeTimeout    *time.Duration `toml:"probe_timeout"`
	UpgradeInterval *time.Duration `toml:"upgrade_interval"`
}

type Config struct {
	Peers   []PeerConfig
	Logging LoggingConfig
}

type PeerConfig struct {
	Interface       string
	PublicKey       wgtypes.Key
	Host            string
	Port            uint16
	Prefer          string
	ProbeAddress    netip.Addr
	StaleAfter      time.Duration
	ProbeTimeout    time.Duration
	UpgradeInterval time.Duration
}

type LoggingConfig struct {
	Level  string `toml:"level"`
	Format string `toml:"format"`
}

func LoadConfig(path string) (Config, error) {
	raw := rawConfig{Logging: LoggingConfig{Level: "info", Format: "text"}}
	metadata, err := toml.DecodeFile(path, &raw)
	if err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if undecoded := metadata.Undecoded(); len(undecoded) != 0 {
		return Config{}, fmt.Errorf("decode config: unknown field %s", undecoded[0])
	}
	if len(raw.Peers) == 0 {
		return Config{}, errors.New("at least one peers entry is required")
	}

	type peerID struct {
		iface string
		key   wgtypes.Key
	}
	seen := make(map[peerID]struct{}, len(raw.Peers))
	cfg := Config{Logging: raw.Logging}
	for i, item := range raw.Peers {
		peer, err := parsePeer(item)
		if err != nil {
			return Config{}, fmt.Errorf("peers[%d].%w", i, err)
		}
		id := peerID{peer.Interface, peer.PublicKey}
		if _, exists := seen[id]; exists {
			return Config{}, fmt.Errorf("peers[%d]: duplicate peer %s on %s", i, peer.PublicKey, peer.Interface)
		}
		seen[id] = struct{}{}
		cfg.Peers = append(cfg.Peers, peer)
	}

	switch cfg.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		return Config{}, fmt.Errorf("logging.level %q is invalid", cfg.Logging.Level)
	}
	switch cfg.Logging.Format {
	case "text", "json":
	default:
		return Config{}, fmt.Errorf("logging.format %q is invalid", cfg.Logging.Format)
	}
	return cfg, nil
}

// parsePeer returns errors that start with the name of the rejected field.
func parsePeer(raw rawPeerConfig) (PeerConfig, error) {
	if raw.Interface == "" || len(raw.Interface) > maxInterfaceNameLength {
		return PeerConfig{}, fmt.Errorf("interface must have 1 to %d characters", maxInterfaceNameLength)
	}
	key, err := wgtypes.ParseKey(raw.PublicKey)
	if err != nil {
		return PeerConfig{}, fmt.Errorf("public_key: %w", err)
	}
	host, portText, err := net.SplitHostPort(raw.Endpoint)
	if err != nil {
		return PeerConfig{}, fmt.Errorf("endpoint: %w", err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if host == "" || err != nil || port == 0 {
		return PeerConfig{}, fmt.Errorf("endpoint %q must be host:port with a port in 1..65535", raw.Endpoint)
	}
	probe, err := netip.ParseAddr(raw.ProbeAddress)
	if err != nil {
		return PeerConfig{}, fmt.Errorf("probe_address: %w", err)
	}
	if probe.Zone() != "" || probe.Is4In6() {
		return PeerConfig{}, errors.New("probe_address must be a plain IPv4 or unzoned IPv6 address")
	}

	peer := PeerConfig{
		Interface:       raw.Interface,
		PublicKey:       key,
		Host:            host,
		Port:            uint16(port),
		Prefer:          raw.Prefer,
		ProbeAddress:    probe,
		StaleAfter:      durationOr(raw.StaleAfter, defaultStaleAfter),
		ProbeTimeout:    durationOr(raw.ProbeTimeout, defaultProbeTimeout),
		UpgradeInterval: durationOr(raw.UpgradeInterval, defaultUpgradeInterval),
	}
	switch peer.Prefer {
	case "":
		peer.Prefer = PreferIPv6
	case PreferIPv6, PreferIPv4, PreferAny:
	default:
		return PeerConfig{}, fmt.Errorf("prefer %q must be ipv6, ipv4 or any", peer.Prefer)
	}
	if peer.StaleAfter < pollInterval {
		return PeerConfig{}, fmt.Errorf("stale_after must be at least %s", pollInterval)
	}
	if peer.ProbeTimeout < minProbeTimeout {
		return PeerConfig{}, fmt.Errorf("probe_timeout must be at least %s", minProbeTimeout)
	}
	if peer.UpgradeInterval < minUpgradeInterval {
		return PeerConfig{}, fmt.Errorf("upgrade_interval must be at least %s", minUpgradeInterval)
	}
	return peer, nil
}

func durationOr(value *time.Duration, fallback time.Duration) time.Duration {
	if value == nil {
		return fallback
	}
	return *value
}
