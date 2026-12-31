#!/usr/bin/env bash
# End-to-end tests with the real openconnect client, covering both the
# OpenConnect (PSK) and the AnyConnect (session resumption) DTLS protocols.
#
#   cargo build && cargo build --example testctl
#   tests/e2e.sh
#
# Needs openconnect, iproute2, ping, nft, socat and openssl. It runs in private network
# and mount namespaces: as root if invoked so, otherwise in a user namespace
# (which needs a subordinate uid range). The host network is never touched.
#
# Environment: BIN_DIR (default target/debug), OPENCONNECT (default openconnect),
# KEEP_LOGS=1 to keep the work directory.
set -euo pipefail

if [[ -z ${E2E_INSIDE:-} ]]; then
    export E2E_INSIDE=1
    if [[ $EUID -eq 0 ]]; then
        exec unshare --net --mount "$0" "$@"
    fi
    exec unshare --map-root-user --map-auto --net --mount "$0" "$@"
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN_DIR=$(realpath "${BIN_DIR:-$ROOT/target/debug}")
OPENCONNECT=${OPENCONNECT:-openconnect}
SERVER=$BIN_DIR/ocserv-tiny
CTL=$BIN_DIR/examples/testctl
WORK=$(mktemp -d)
DB=$WORK/server.db
URL=https://172.31.0.1:4443
PASSWORD='pa&ss <w0rd>'
ANYCONNECT_AGENT='AnyConnect Linux_64 4.10.08029'
SERVER_PID=
declare -A CLIENT_PID

fail() {
    echo "FAIL: $*" >&2
    echo "--- server log" >&2
    tail -n 40 "$WORK/server.log" >&2 || true
    for log in "$WORK"/*.client; do
        [[ -e $log ]] || continue
        echo "--- $(basename "$log")" >&2
        tail -n 25 "$log" >&2
    done
    exit 1
}

cleanup() {
    for pid in "${CLIENT_PID[@]}" $SERVER_PID; do
        kill "$pid" 2>/dev/null || true
    done
    for ns in c1 c2; do ip netns del $ns 2>/dev/null || true; done
    if [[ -n ${KEEP_LOGS:-} ]]; then
        echo "logs kept in $WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

# wait_for SECONDS COMMAND...
wait_for() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        ((SECONDS < deadline)) || return 1
        sleep 0.2
    done
}

gone() { ! kill -0 "$1" 2>/dev/null; }

make_cert() { # NAME KEYSPEC...
    local name=$1
    shift
    openssl req -x509 "$@" -nodes -days 2 -subj "/CN=ocserv-tiny test" \
        -addext "subjectAltName=IP:172.31.0.1" \
        -keyout "$WORK/$name.key" -out "$WORK/$name.pem" 2>/dev/null
    chmod 600 "$WORK/$name.key"
}

setup_network() {
    mount -t tmpfs tmpfs /run
    ip link set lo up
    local n
    for n in 1 2; do
        ip netns add "c$n"
        ip link add "s$n" type veth peer name "v$n"
        ip link set "v$n" netns "c$n"
        ip link set "s$n" up
        ip -n "c$n" link set lo up
        ip -n "c$n" link set "v$n" up
        ip -n "c$n" addr add "172.31.$((n - 1)).2/24" dev "v$n"
        ip addr add "172.31.$((n - 1)).1/24" dev "s$n"
    done
    # c2 reaches the server through an address that is not on the link it uses,
    # which only works if DTLS replies leave from the address the client chose.
    ip -n c2 route add 172.31.0.1/32 via 172.31.1.1
    # Counts the DTLS datagrams the first client sends.
    ip netns exec c1 nft -f - <<'EOF'
table inet count {
    counter dtls {}
    chain out {
        type filter hook output priority 0;
        udp dport 4443 counter name dtls
    }
}
EOF
    cat >"$WORK/vpn-script" <<'EOF'
#!/bin/sh
case "$reason" in
connect)
    env >"$OUT"
    ip link set "$TUNDEV" up mtu "$INTERNAL_IP4_MTU"
    ip addr add "$INTERNAL_IP4_ADDRESS/32" dev "$TUNDEV"
    ip route add 10.10.0.0/24 dev "$TUNDEV"
    if [ -n "$INTERNAL_IP6_NETMASK" ]; then
        ip -6 addr add "$INTERNAL_IP6_NETMASK" dev "$TUNDEV" nodad
    fi
    ;;
esac
EOF
    chmod +x "$WORK/vpn-script"
}

setup_database() {
    make_cert ec -newkey ec -pkeyopt ec_paramgen_curve:prime256v1
    make_cert rsa -newkey rsa:2048
    for setting in "certificate_path $WORK/ec.pem" "private_key_path $WORK/ec.key" \
        "tcp_port 4443" "udp_port 4443" "run_as_user nobody" "tun_name vpnsrv" \
        "ipv6_pool fd00:10::/64" "max_auth_failures 100"; do
        # shellcheck disable=SC2086
        "$CTL" "$DB" set $setting
    done
    "$CTL" "$DB" group dev
    "$CTL" "$DB" user alice "$PASSWORD"
    "$CTL" "$DB" user bob "$PASSWORD" dev
    "$CTL" "$DB" net dev route-include 192.168.50.0/24
    "$CTL" "$DB" net dev dns 10.20.0.53
    "$CTL" "$DB" net dev split-dns corp.example
}

start_server() {
    RUST_LOG=debug "$SERVER" serve --db "$DB" >"$WORK/server.log" 2>&1 &
    SERVER_PID=$!
    wait_for 10 grep -q "runner started" "$WORK/server.log" || fail "server did not start"
}

# connect NAMESPACE USER [openconnect options...]
connect() {
    local ns=$1 user=$2
    shift 2
    rm -f "$WORK/$ns.env"
    OUT=$WORK/$ns.env ip netns exec "$ns" "$OPENCONNECT" --protocol=anyconnect \
        --user "$user" --passwd-on-stdin --non-inter --cafile "$WORK/ca.pem" --no-system-trust \
        --script "$WORK/vpn-script" --reconnect-timeout 60 --verbose "$@" "$URL" \
        <<<"$PASSWORD" >"$WORK/$ns.client" 2>&1 &
    CLIENT_PID[$ns]=$!
    wait_for 15 test -s "$WORK/$ns.env" || fail "$user could not connect ($*)"
}

disconnect() {
    local pid=${CLIENT_PID[$1]}
    kill -INT "$pid" 2>/dev/null || true
    wait_for 10 gone "$pid" || fail "client in $1 did not exit"
    wait "$pid" 2>/dev/null || true
    unset "CLIENT_PID[$1]"
}

reachable() { # NAMESPACE ADDRESS
    ip netns exec "$1" ping -c 1 -W 1 "$2"
}

dtls_packets() {
    ip netns exec c1 nft list counter inet count dtls | awk '/packets/ {print $2}'
}

# expect_tunnel NAMESPACE: IPv4 and IPv6 reach the server end of the tunnel.
expect_tunnel() {
    wait_for 10 reachable "$1" 10.10.0.1 || fail "no IPv4 through the tunnel"
    wait_for 10 reachable "$1" fd00:10::1 || fail "no IPv6 through the tunnel"
    ip netns exec "$1" ping -c 3 -i 0.2 -W 2 -s 1300 10.10.0.1 >/dev/null ||
        fail "large packets are lost"
}

# expect_dtls DESCRIPTION: the data really travels over UDP.
expect_dtls() {
    wait_for 10 grep -q "Established DTLS connection" "$WORK/c1.client" ||
        fail "$1: client did not establish DTLS"
    local before
    before=$(dtls_packets)
    ip netns exec c1 ping -c 10 -i 0.05 -W 2 10.10.0.1 >/dev/null || fail "$1: ping over DTLS"
    (($(dtls_packets) - before >= 10)) || fail "$1: traffic did not use DTLS"
}

test_openconnect_protocol() {
    connect c1 alice
    grep -q "X-DTLS-CipherSuite: PSK-NEGOTIATE" "$WORK/c1.client" || fail "PSK not negotiated"
    expect_dtls "PSK-NEGOTIATE"
    expect_tunnel c1
    disconnect c1
}

test_anyconnect_protocol() {
    local cipher
    for cipher in AES128-GCM-SHA256 AES256-GCM-SHA384; do
        connect c1 alice --useragent "$ANYCONNECT_AGENT" --dtls12-ciphers "$cipher"
        grep -q "X-DTLS12-CipherSuite: $cipher" "$WORK/c1.client" ||
            fail "$cipher not negotiated"
        ! grep -q "PSK-NEGOTIATE" "$WORK/c1.client" || fail "client still offered PSK"
        expect_dtls "AnyConnect $cipher"
        # Static RSA key exchange here means the session was resumed, not PSK.
        local bits=${cipher#AES}
        grep -q "Ciphersuite (DTLS1.2)-(RSA)-(AES-${bits%%-*}-GCM)" "$WORK/c1.client" ||
            fail "$cipher: unexpected DTLS ciphersuite"
        expect_tunnel c1
        disconnect c1
    done
}

test_tls_only() {
    connect c1 alice --no-dtls
    expect_tunnel c1
    disconnect c1
    # The legacy urlencoded login.
    connect c1 alice --no-xmlpost --no-dtls
    expect_tunnel c1
    disconnect c1
}

test_wrong_password() {
    if echo wrong | timeout 15 ip netns exec c1 "$OPENCONNECT" --user alice --passwd-on-stdin \
        --non-inter --cafile "$WORK/ca.pem" --no-system-trust --script "$WORK/vpn-script" \
        "$URL" >"$WORK/c1.client" 2>&1; then
        fail "a wrong password was accepted"
    fi
    grep -q "401" "$WORK/c1.client" || fail "no 401 for a wrong password"
}

test_group_settings() {
    connect c1 bob
    grep -q "^CISCO_SPLIT_INC_0_ADDR=192.168.50.0$" "$WORK/c1.env" || fail "group route missing"
    grep -q "^INTERNAL_IP4_DNS=10.20.0.53$" "$WORK/c1.env" || fail "group DNS missing"
    grep -q "^CISCO_SPLIT_DNS=corp.example$" "$WORK/c1.env" || fail "split DNS missing"
    disconnect c1
}

test_privilege_separation() {
    connect c1 alice
    local runner
    runner=$(pgrep -P "$SERVER_PID") || fail "no runner process"
    grep -qE "^Uid:\s+65534\s+65534\s+65534" "/proc/$runner/status" || fail "runner uid"
    grep -qE "^CapEff:\s+0+$" "/proc/$runner/status" || fail "runner kept capabilities"
    grep -qE "^NoNewPrivs:\s+1$" "/proc/$runner/status" || fail "no_new_privs not set"
    if ls -l "/proc/$runner/fd" 2>/dev/null | grep -q -e server.db -e '\.key' -e /dev/net/tun; then
        fail "runner holds the database, the key or the TUN device"
    fi
    ls -l "/proc/$SERVER_PID/fd" | grep -q /dev/net/tun || fail "cannot see the TUN device at all"

    # A crashed runner is replaced and the client resumes with its cookie.
    kill -9 "$runner"
    wait_for 30 reachable c1 10.10.0.1 || fail "client did not resume after a runner crash"
    [[ $(pgrep -P "$SERVER_PID") != "$runner" ]] || fail "runner not replaced"
    disconnect c1
}

test_kick_and_disable() {
    connect c1 alice
    local pid=${CLIENT_PID[c1]}
    "$CTL" "$DB" sessions | grep -q "^alice 10.10.0.* true$" || fail "session not listed"
    "$CTL" "$DB" kick alice
    wait_for 15 gone "$pid" || fail "kicked client is still running"
    unset "CLIENT_PID[c1]"
    ! "$CTL" "$DB" sessions | grep -q alice || fail "kicked session still listed"

    connect c1 bob
    pid=${CLIENT_PID[c1]}
    "$CTL" "$DB" disable bob
    wait_for 15 gone "$pid" || fail "disabled user stayed connected"
    unset "CLIENT_PID[c1]"
}

test_client_isolation() {
    connect c1 alice
    connect c2 alice
    local other
    other=$(sed -n 's/^INTERNAL_IP4_ADDRESS=//p' "$WORK/c2.env")
    wait_for 10 reachable c2 10.10.0.1 || fail "second client has no tunnel"
    grep -q "Established DTLS connection" "$WORK/c2.client" ||
        fail "no DTLS through the secondary server address"
    ! reachable c1 "$other" >/dev/null || fail "clients can reach each other by default"
    "$CTL" "$DB" set client_to_client yes
    wait_for 10 reachable c1 "$other" || fail "client_to_client does not work"
    disconnect c2
    disconnect c1
}

listening() { ss -Hltn "sport = :5000" | grep -q .; }

# Sustained traffic queues many packets at once, which pings never do.
test_bulk_transfer() {
    local mode size=$((64 * 1024 * 1024)) got listener
    for mode in --no-dtls ""; do
        # shellcheck disable=SC2086
        connect c1 alice $mode
        wait_for 10 reachable c1 10.10.0.1 || fail "no IPv4 through the tunnel"

        socat -u TCP-LISTEN:5000,reuseaddr,bind=10.10.0.1 "CREATE:$WORK/upload" &
        listener=$!
        wait_for 5 listening || fail "no listener"
        head -c "$size" /dev/zero |
            timeout 60 ip netns exec c1 socat -u - TCP:10.10.0.1:5000 ||
            fail "upload stalled ${mode:-with DTLS}"
        wait "$listener"
        (($(stat -c %s "$WORK/upload") == size)) || fail "upload truncated ${mode:-with DTLS}"

        head -c "$size" /dev/zero |
            socat -u - TCP-LISTEN:5000,reuseaddr,bind=10.10.0.1 &
        listener=$!
        wait_for 5 listening || fail "no listener"
        got=$(timeout 60 ip netns exec c1 socat -u TCP:10.10.0.1:5000 - | wc -c) ||
            fail "download stalled ${mode:-with DTLS}"
        ((got == size)) || fail "download truncated ${mode:-with DTLS}"
        wait "$listener"

        ! gone "${CLIENT_PID[c1]}" || fail "client died under load ${mode:-with DTLS}"
        disconnect c1
    done
}

test_certificate_reload() {
    "$CTL" "$DB" set private_key_path "$WORK/rsa.key"
    "$CTL" "$DB" set certificate_path "$WORK/rsa.pem"
    kill -HUP "$SERVER_PID"
    cp "$WORK/rsa.pem" "$WORK/ca.pem"
    sleep 2
    connect c1 alice
    expect_dtls "RSA certificate"
    disconnect c1
}

test_unusable_account() {
    "$CTL" "$DB" set run_as_user no-such-user
    wait_for 10 grep -q "run_as_user not applied" "$WORK/server.log" || fail "no warning"
    connect c1 alice
    disconnect c1
    "$CTL" "$DB" set run_as_user nobody
}

setup_network
setup_database
cp "$WORK/ec.pem" "$WORK/ca.pem"
start_server

for test in test_openconnect_protocol test_anyconnect_protocol test_tls_only \
    test_wrong_password test_group_settings test_privilege_separation \
    test_kick_and_disable test_client_isolation test_bulk_transfer test_certificate_reload \
    test_unusable_account; do
    echo "== $test"
    $test
done

kill -TERM "$SERVER_PID"
wait "$SERVER_PID" || fail "server did not exit cleanly"
SERVER_PID=
[[ ! -e $DB.sock ]] || fail "admin socket left behind"
echo "all end-to-end tests passed"
