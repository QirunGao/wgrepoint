# wgrepoint

`wgrepoint` keeps a WireGuard peer reachable when its address changes. WireGuard
resolves a peer hostname only once, when the tunnel is configured. This daemon
re-points the endpoint when the tunnel is dead:

- it resolves the hostname again and tries every address;
- it prefers one address family, IPv6 by default, and falls back to the other;
- it returns to the preferred family later and undoes that quickly if it fails.

It changes only the endpoint of the configured peers. Interfaces, keys, routes,
firewall rules, MTU and dynamic DNS remain the job of your network
configuration.

Run it on one side of a tunnel only. The other side is passive and learns the
endpoint by roaming.

## Install

Download a package from GitHub Releases and install it:

```sh
sudo apt install ./wgrepoint_0.1.0_amd64.deb
sudoedit /etc/wgrepoint/config.toml
sudo systemctl enable --now wgrepoint.service
```

RPM packages are built as well. Linux 5.7 or later is required. After a package
upgrade or a configuration change, run
`sudo systemctl restart wgrepoint.service`.

`sudo apt purge wgrepoint` stops the service and removes it together with its
configuration. The tunnel keeps its current endpoint.

## Configuration

```toml
[[peers]]
interface = "wg-example"
public_key = "<peer public key>"
endpoint = "peer.example.com:51821"
probe_address = "10.0.0.1"

# Optional, shown with their defaults.
prefer = "ipv6"
stale_after = "180s"
probe_timeout = "20s"
upgrade_interval = "6h"

[logging]
level = "info"
format = "text"
```

| Key | Meaning |
| --- | --- |
| `interface`, `public_key` | The existing WireGuard peer to watch |
| `endpoint` | Hostname and port of the peer |
| `probe_address` | An address inside the peer's `AllowedIPs` that does not belong to this host. Nothing has to listen there |
| `prefer` | `ipv6`, `ipv4`, or `any` to use the resolver order and never switch back |
| `stale_after` | Silence after which the peer is probed, at least 5 s |
| `probe_timeout` | Time an endpoint gets to answer, at least 15 s |
| `upgrade_interval` | Time on the other family before the preferred one is tried again, at least 1 min |

Repeat `[[peers]]` for more peers. Each one is handled independently. Unknown
keys and invalid values are rejected before anything is changed.

## How it works

The daemon reads the received byte counter every 5 seconds. While it grows, the
peer is healthy and its endpoint is left alone, even if DNS disagrees.

After `stale_after` without received bytes, the daemon sends one small UDP
datagram through the tunnel to `probe_address`. A working WireGuard peer answers
within about 10 seconds with a keepalive, whether or not the inner address
exists. An idle tunnel is therefore not mistaken for a dead one. The same probe
runs once at startup.

If the probe stays unanswered for `probe_timeout`, the hostname is resolved and
each address with a local route is tried in turn, preferred family first. After
a failed round the daemon waits 10 seconds, doubling up to 60, and resolves
again. A failed lookup never changes the endpoint.

An attempt to return to the preferred family interrupts the tunnel for at most
`probe_timeout` plus a moment for each preferred address that does not work.
Failed attempts double the interval, up to four times `upgrade_interval`.

If the probe itself cannot be sent, for example because the interface is down,
the daemon logs it and keeps the endpoint.

## Limits

- The DNS resolver must be reachable outside the tunnel. With a full tunnel
  (`0.0.0.0/0` or `::/0` in `AllowedIPs`) lookups through a dead tunnel fail, so
  the peer cannot be recovered.
- Endpoint routes are checked in the main routing context. Policy routing based
  on the WireGuard firewall mark is not considered.

## Operation

```sh
wgrepoint -c /etc/wgrepoint/config.toml
wgrepoint --version
journalctl -u wgrepoint.service
```

The service runs as root with its capabilities restricted to `CAP_NET_ADMIN`.
Private keys are never logged.

## Build

```sh
go test ./...
CGO_ENABLED=0 GOOS=linux go build ./cmd/wgrepoint
goreleaser release --snapshot --clean --config release/goreleaser.yaml
```

`tests/netns.sh` tests a built package against the real kernel. It needs root on
a Debian based Linux host, but uses only temporary network namespaces and does
not install the package:

```sh
sudo bash tests/netns.sh wgrepoint_<version>_amd64.deb
```

## Release

Pushing a `v*` tag runs all tests, including the network namespace tests, and
then publishes the packages. The tag sets the version. A tag such as
`v0.1.0-rc.1` is published as a prerelease.

```sh
git tag v0.1.0
git push origin v0.1.0
```

## License

[Apache-2.0](LICENSE)
