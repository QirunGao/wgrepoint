#!/bin/bash
# Tests a wgrepoint package against the real kernel in network namespaces.
#
#   sudo ./netns.sh wgrepoint_<version>_<arch>.deb
#
# The package is unpacked, not installed. Every interface, route, firewall rule
# and WireGuard key lives in temporary namespaces without a link to the host
# network. The daemon runs in a transient systemd unit with the sandbox of the
# packaged unit. Scenarios run in parallel and take about two minutes.
#
#   active (daemon) --- router (IPv4 masquerade, no new inbound) --- passive
set -euo pipefail

readonly HOST=peer.test PORT=51821
readonly V4_A=198.51.100.2
readonly V6_A=2001:db8:b::2 V6_B=2001:db8:b::3
readonly V6_DEAD1=2001:db8:b::8 V6_DEAD2=2001:db8:b::9
readonly EP4_A=$V4_A:$PORT EP6_A=[$V6_A]:$PORT EP6_B=[$V6_B]:$PORT
readonly SKIPPED=77

readonly RUN_ID=wgrt-$$
SCENARIOS=(
    probe_idle address_change fallback return_preferred failed_upgrade
    dead_addresses lookup_failure late_packet idle_untouched
    interface_recreated two_peers ipv4_only ipv6_only
)

die() {
    echo "error: $*" >&2
    exit 1
}

cleanup() {
    trap - EXIT INT TERM
    local pid name
    for pid in $(jobs -p); do kill "$pid" 2>/dev/null || true; done
    systemctl stop "$RUN_ID-*.service" 2>/dev/null || true
    for name in $(ip netns list | awk '{print $1}' | grep "^$RUN_ID-" || true); do
        ip netns pids "$name" | xargs -r kill 2>/dev/null || true
        ip netns del "$name" || true
    done
    [[ -n ${WORK:-} ]] && rm -rf -- "$WORK"
}

# --- Helpers used inside a scenario. A, R, P are its namespaces, DIR its files.

in_ns() { ip netns exec "$@"; }

sysctl_ns() { # namespace key value
    in_ns "$1" sh -c "echo $3 > /proc/sys/net/$2"
}

endpoint() { in_ns "$A" wg show "${1:-wg0}" endpoints | cut -f2; }
received() { in_ns "$A" wg show wg0 transfer | cut -f2; }

fail() {
    echo "FAILED: $*"
    exit 1
}

wait_endpoint() { # expected seconds [interface]
    local end=$((SECONDS + $2))
    until [[ $(endpoint "${3:-wg0}") == "$1" ]]; do
        ((SECONDS < end)) || fail "endpoint is $(endpoint "${3:-wg0}"), expected $1 within $2 s"
        sleep 0.5
    done
}

# The caller reads the baseline before the event under test. A handshake can
# finish at once, and the next answer of an idle tunnel may take 20 s.
wait_received() { # baseline seconds
    local end=$((SECONDS + $2))
    until (($(received) > $1)); do
        ((SECONDS < end)) || fail "no bytes received within $2 s"
        sleep 0.5
    done
}

wait_log() { # text seconds
    local end=$((SECONDS + $2))
    until grep -q "$1" "$DIR/log"; do
        ((SECONDS < end)) || fail "log lacks '$1' after $2 s"
        sleep 0.5
    done
}

expect_no_log() { ! grep -E "$1" "$DIR/log" || fail "unexpected log entry"; }

set_hosts() { # addresses of the peer; rewritten in place for the bind mount
    local address
    for address in "$@"; do echo "$address $HOST"; done >"$DIR/hosts"
}

block_ipv6() {
    in_ns "$R" nft -f - <<'EOF'
table ip6 block {
    chain forward { type filter hook forward priority -10; policy drop; }
}
EOF
}

# Keys go through a pipe because AppArmor on Ubuntu lets wg open files only below
# /etc/wireguard.
active_tunnel() { # interface index keepalive
    ip -n "$A" link add "$1" mtu 1400 type wireguard
    cat "$DIR/active.key" | in_ns "$A" wg set "$1" private-key /dev/stdin \
        peer "$(<"$DIR/passive.pub")" allowed-ips "10.99.$2.0/24" persistent-keepalive "$3"
    ip -n "$A" addr add "10.98.$2.1/24" dev "$1"
    ip -n "$A" link set "$1" up
    ip -n "$A" route add "10.99.$2.0/24" dev "$1"
}

# The passive side has neither an endpoint nor a keepalive.
passive_tunnel() { # interface index port
    ip -n "$P" link add "$1" mtu 1400 type wireguard
    cat "$DIR/passive.key" | in_ns "$P" wg set "$1" listen-port "$3" private-key /dev/stdin \
        peer "$(<"$DIR/active.pub")" allowed-ips "10.98.$2.0/24"
    ip -n "$P" addr add "10.99.$2.1/24" dev "$1"
    ip -n "$P" link set "$1" up
    ip -n "$P" route add "10.98.$2.0/24" dev "$1"
}

set_endpoint() { in_ns "$A" wg set wg0 peer "$(<"$DIR/passive.pub")" endpoint "$1"; }

setup() { # [keepalive]
    local ns
    for ns in "$A" "$R" "$P"; do
        ip netns add "$ns"
        sysctl_ns "$ns" ipv6/conf/default/accept_dad 0
        sysctl_ns "$ns" ipv4/ip_forward 0
        ip -n "$ns" link set lo up
    done
    sysctl_ns "$R" ipv4/ip_forward 1
    sysctl_ns "$R" ipv6/conf/all/forwarding 1

    ip -n "$A" link add wan type veth peer name inside netns "$R"
    ip -n "$P" link add wan type veth peer name outside netns "$R"
    ip -n "$R" addr add 192.0.2.1/24 dev inside
    ip -n "$R" addr add 2001:db8:a::1/64 dev inside nodad
    ip -n "$R" addr add 198.51.100.1/24 dev outside
    ip -n "$R" addr add 2001:db8:b::1/64 dev outside nodad
    ip -n "$A" addr add 192.0.2.2/24 dev wan
    ip -n "$A" addr add 2001:db8:a::2/64 dev wan nodad
    ip -n "$P" addr add "$V4_A/24" dev wan
    ip -n "$P" addr add "$V6_A/64" dev wan nodad
    ip -n "$R" link set inside up
    ip -n "$R" link set outside up
    ip -n "$A" link set wan up
    ip -n "$P" link set wan up
    ip -n "$A" route add default via 192.0.2.1
    ip -n "$A" -6 route add default via 2001:db8:a::1
    ip -n "$P" route add default via 198.51.100.1
    ip -n "$P" -6 route add default via 2001:db8:b::1

    in_ns "$R" nft -f - <<'EOF'
table inet filter {
    chain forward {
        type filter hook forward priority 0; policy accept;
        iifname "outside" oifname "inside" ct state new drop
    }
}
table ip nat {
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        oifname "outside" masquerade
    }
}
EOF

    wg genkey | tee "$DIR/active.key" | wg pubkey >"$DIR/active.pub"
    wg genkey | tee "$DIR/passive.key" | wg pubkey >"$DIR/passive.pub"
    passive_tunnel wg0 1 "$PORT"
    active_tunnel wg0 1 "${1:-25}"
    set_hosts "$V6_A" "$V4_A"
    # Nothing listens here, so names missing from the hosts file fail to resolve.
    echo "nameserver 127.0.0.1" >"$DIR/resolv.conf"
    : >"$DIR/config.toml"
}

# The probed address does not exist, so only WireGuard itself can answer.
configure_peer() { # prefer [interface index port]
    cat >>"$DIR/config.toml" <<EOF
[[peers]]
interface = "${2:-wg0}"
public_key = "$(<"$DIR/passive.pub")"
endpoint = "$HOST:${4:-$PORT}"
probe_address = "10.99.${3:-1}.200"
prefer = "$1"
stale_after = "5s"
probe_timeout = "15s"
upgrade_interval = "1m"
EOF
}

start_daemon() {
    systemd-run --quiet --collect --unit="$UNIT" "${SANDBOX[@]}" \
        -p NetworkNamespacePath="/run/netns/$A" \
        -p BindReadOnlyPaths="$DIR/hosts:/etc/hosts" \
        -p BindReadOnlyPaths="$DIR/resolv.conf:/etc/resolv.conf" \
        -p StandardOutput="append:$DIR/log" -p StandardError="append:$DIR/log" \
        "$BINARY" -c "$DIR/config.toml"
    wait_log "watching peer" 5
}

# --- Scenarios

probe_idle() { # The assumption behind the health check: an idle peer answers.
    setup 0
    set_endpoint "$EP6_A"
    in_ns "$A" bash -c "echo x >/dev/udp/10.99.1.200/9"
    sleep 14 # Let the answer to this first packet pass.
    local before
    before=$(received)
    sleep 5
    [[ $(received) == "$before" ]] || fail "the tunnel is not idle"
    configure_peer ipv6
    start_daemon
    wait_received "$before" 14
    echo "idle tunnel received $(($(received) - before)) bytes after the probe"
    [[ $(endpoint) == "$EP6_A" ]] || fail "endpoint changed to $(endpoint)"
}

address_change() {
    setup
    set_endpoint "$EP6_A"
    configure_peer ipv6
    local before
    before=$(received)
    start_daemon
    wait_received "$before" 15
    ip -n "$P" addr del "$V6_A/64" dev wan
    before=$(received)
    ip -n "$P" addr add "$V6_B/64" dev wan nodad
    set_hosts "$V6_B" "$V4_A"
    wait_endpoint "$EP6_B" 45
    wait_received "$before" 15
    ip -n "$P" addr del "$V6_B/64" dev wan
    before=$(received)
    set_hosts "$V4_A"
    wait_endpoint "$EP4_A" 45
    wait_received "$before" 15
}

fallback() {
    setup
    set_endpoint "$EP6_A"
    configure_peer ipv6
    local before
    before=$(received)
    start_daemon
    wait_received "$before" 15
    block_ipv6
    before=$(received)
    wait_endpoint "$EP4_A" 60
    wait_received "$before" 15
}

return_preferred() {
    setup
    set_endpoint "$EP4_A"
    configure_peer ipv6
    start_daemon
    wait_log "switched to preferred endpoint" 130
    [[ $(endpoint) == "$EP6_A" ]] || fail "endpoint is $(endpoint)"
}

failed_upgrade() {
    setup
    set_endpoint "$EP4_A"
    block_ipv6
    configure_peer ipv6
    start_daemon
    wait_endpoint "$EP6_A" 110
    local before since=$SECONDS
    before=$(received) # IPv6 is blocked, so only the restored path adds bytes.
    wait_endpoint "$EP4_A" 20
    echo "restored after about $((SECONDS - since)) s"
    wait_received "$before" 15
}

dead_addresses() {
    setup
    set_endpoint "[$V6_DEAD1]:$PORT"
    set_hosts "$V6_DEAD1" "$V6_DEAD2" "$V4_A"
    configure_peer ipv6
    local before
    before=$(received)
    start_daemon
    wait_endpoint "$EP4_A" 70
    wait_received "$before" 15
}

lookup_failure() {
    setup
    set_endpoint "[$V6_DEAD1]:$PORT"
    set_hosts
    configure_peer ipv6
    start_daemon
    wait_log "recovery failed" 40
    [[ $(endpoint) == "[$V6_DEAD1]:$PORT" ]] || fail "endpoint changed to $(endpoint)"
    local before
    before=$(received)
    set_hosts "$V6_A"
    wait_endpoint "$EP6_A" 40
    wait_received "$before" 15
}

late_packet() { # Old-path packets arrive for 400 ms after the switch.
    setup
    if ! in_ns "$P" tc qdisc add dev wan root netem delay 400ms; then
        echo "netem is not available"
        exit "$SKIPPED"
    fi
    local before
    before=$(received)
    set_endpoint "$EP4_A"
    wait_received "$before" 20
    # The active side drops these silently, so traffic flows one way only.
    in_ns "$P" bash -c 'while :; do echo x >/dev/udp/10.98.1.77/9; sleep 0.2; done' &
    configure_peer ipv6
    start_daemon
    wait_log "switched to preferred endpoint" 100
    sleep 3
    [[ $(endpoint) == "$EP6_A" ]] || fail "endpoint went back to $(endpoint)"
}

idle_untouched() { # The current address works but is not in DNS.
    setup
    ip -n "$P" addr add "$V6_B/64" dev wan nodad
    set_endpoint "$EP6_B"
    configure_peer ipv6
    start_daemon
    sleep 60
    [[ $(endpoint) == "$EP6_B" ]] || fail "endpoint changed to $(endpoint)"
    expect_no_log "trying|dead"
}

interface_recreated() {
    setup
    set_endpoint "$EP6_A"
    configure_peer ipv6
    local before
    before=$(received)
    start_daemon
    wait_received "$before" 15
    ip -n "$A" link del wg0
    wait_log "peer unavailable" 25
    active_tunnel wg0 1 25
    wait_endpoint "$EP6_A" 20
    wait_received 0 15 # The new interface counts from zero.
}

two_peers() {
    setup
    passive_tunnel wg1 2 $((PORT + 1))
    active_tunnel wg1 2 25
    configure_peer ipv6 wg0 1 "$PORT"
    configure_peer ipv4 wg1 2 $((PORT + 1))
    start_daemon
    wait_endpoint "$EP6_A" 15 wg0
    wait_endpoint "$V4_A:$((PORT + 1))" 15 wg1
    sleep 20
    wait_endpoint "$EP6_A" 1 wg0
    wait_endpoint "$V4_A:$((PORT + 1))" 1 wg1
}

ipv4_only() { # DNS has an IPv6 address, but this host has no IPv6 route.
    setup
    ip -n "$A" -6 route del default
    set_endpoint "$EP4_A"
    configure_peer ipv6
    start_daemon
    sleep 100
    [[ $(endpoint) == "$EP4_A" ]] || fail "endpoint changed to $(endpoint)"
    expect_no_log "trying|dead"
}

ipv6_only() { # The preferred family has no DNS record.
    setup
    set_hosts "$V6_A"
    set_endpoint "$EP6_A"
    configure_peer ipv4
    start_daemon
    sleep 100
    [[ $(endpoint) == "$EP6_A" ]] || fail "endpoint changed to $(endpoint)"
    expect_no_log "trying|dead"
}

run_scenario() { # name
    A=$RUN_ID-$1-a R=$RUN_ID-$1-r P=$RUN_ID-$1-p
    UNIT=$RUN_ID-$1 DIR=$WORK/$1
    mkdir "$DIR"
    "$1"
    systemctl is-active --quiet "$UNIT.service" || fail "the daemon is not running"
}

# --- Main

[[ $# == 1 && -f $1 ]] || die "usage: sudo $0 wgrepoint_<version>_<arch>.deb"
[[ $EUID == 0 ]] || die "run as root"
for tool in dpkg-deb ip nft systemd-run tc wg; do
    command -v "$tool" >/dev/null || die "$tool is missing"
done

trap cleanup EXIT
trap 'exit 130' INT TERM
# Not below /tmp or /run: the sandbox hides the first and Debian mounts the
# second without execute permission.
WORK=$(mktemp -d /var/lib/wgrepoint-test.XXXXXX)
dpkg-deb -x "$1" "$WORK/package"
readonly BINARY=$WORK/package/usr/sbin/wgrepoint
"$BINARY" --version >/dev/null || die "the package does not run on this machine"

SANDBOX=()
while IFS= read -r property; do
    SANDBOX+=(-p "$property")
done < <(sed -n '/^\[Service\]/,/^\[Install\]/p' "$WORK/package/lib/systemd/system/wgrepoint.service" |
    grep -E '^[A-Za-z]+=' | grep -vE '^(Type|ExecStart|Restart|RestartSec)=')

echo "Running ${#SCENARIOS[@]} scenarios in parallel, about two minutes..."
declare -A pids
for name in "${SCENARIOS[@]}"; do
    (run_scenario "$name") >"$WORK/$name.out" 2>&1 &
    pids[$name]=$!
done

failed=0
for name in "${SCENARIOS[@]}"; do
    status=0
    wait "${pids[$name]}" || status=$?
    case $status in
    0) echo "PASS  $name" ;;
    "$SKIPPED") echo "SKIP  $name: $(tail -n 1 "$WORK/$name.out")" ;;
    *)
        failed=$((failed + 1))
        echo "FAIL  $name"
        sed 's/^/      /' "$WORK/$name.out"
        [[ ! -f $WORK/$name/log ]] || tail -n 30 "$WORK/$name/log" | sed 's/^/      log: /'
        ;;
    esac
done

((failed == 0)) || die "$failed scenario(s) failed"
echo "No scenario failed."
