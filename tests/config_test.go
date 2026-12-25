package tests

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"wgrepoint/app"
)

const minimalConfig = `[[peers]]
interface = "wg-example"
public_key = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
endpoint = "peer.example.com:51821"
probe_address = "10.0.0.1"
`

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := app.LoadConfig(writeConfig(t, minimalConfig))
	if err != nil {
		t.Fatal(err)
	}
	peer := cfg.Peers[0]
	if peer.Host != "peer.example.com" || peer.Port != 51821 || peer.ProbeAddress != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("peer = %+v", peer)
	}
	if peer.Prefer != "ipv6" || peer.StaleAfter != 180*time.Second || peer.ProbeTimeout != 20*time.Second || peer.UpgradeInterval != 6*time.Hour {
		t.Fatalf("defaults = %+v", peer)
	}
	if cfg.Logging != (app.LoggingConfig{Level: "info", Format: "text"}) {
		t.Fatalf("logging = %+v", cfg.Logging)
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	if _, err := app.LoadConfig("../release/config.example.toml"); err != nil {
		t.Fatal(err)
	}
}

func TestRunRejectsInvalidConfig(t *testing.T) {
	tests := map[string]struct{ config, want string }{
		"no peers":          {"", "at least one peers entry"},
		"unknown field":     {minimalConfig + "typo = 1\n", "unknown field peers.typo"},
		"duplicate peer":    {minimalConfig + minimalConfig, "duplicate peer"},
		"interface":         {strings.Replace(minimalConfig, "wg-example", "wg-interface-too-long", 1), "peers[0].interface"},
		"public key":        {strings.Replace(minimalConfig, "AQAA", "", 1), "peers[0].public_key"},
		"endpoint port":     {strings.Replace(minimalConfig, ":51821", ":0", 1), "peers[0].endpoint"},
		"endpoint no port":  {strings.Replace(minimalConfig, ":51821", "", 1), "peers[0].endpoint"},
		"probe address":     {strings.Replace(minimalConfig, "10.0.0.1", "10.0.0.0/24", 1), "peers[0].probe_address"},
		"prefer":            {minimalConfig + "prefer = \"ipv5\"\n", "peers[0].prefer"},
		"zero duration":     {minimalConfig + "stale_after = \"0s\"\n", "peers[0].stale_after"},
		"unitless duration": {minimalConfig + "upgrade_interval = 6\n", "peers[0].upgrade_interval"},
		"short probe":       {minimalConfig + "probe_timeout = \"10s\"\n", "peers[0].probe_timeout"},
		"logging level":     {minimalConfig + "[logging]\nlevel = \"loud\"\n", "logging.level"},
		"logging format":    {minimalConfig + "[logging]\nformat = \"xml\"\n", "logging.format"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := runCLI("-c", writeConfig(t, test.config))
			if code != 1 || !strings.Contains(stderr, test.want) {
				t.Fatalf("exit=%d stderr=%q, want %q", code, stderr, test.want)
			}
		})
	}
}
