#!/usr/bin/env bash
# Run only on a disposable Linux runner. Every network change stays inside a new namespace.
set -euo pipefail
umask 077
dotnet=$1
relay=$2
agent=$3
client=${4:-}
native=${5:-}
tmp=$(mktemp -d)
ns="veil-$$"
created=()
run() { local site=$1; shift; ip netns exec "$ns-$site" "$@"; }
cleanup() {
  status=$?
  set +e
  if ((status)); then
    tail -n 40 "$tmp"/*.log
    for i in 1 2 h; do run "$i" ip route; run "$i" wg show mesh endpoints; run "$i" wg show mesh latest-handshakes; done
  fi
  for n in "${created[@]}"; do
    ip netns pids "$n" | xargs -r kill
    ip netns del "$n"
  done
  rm -rf "$tmp"
}
trap cleanup EXIT
for site in h 1 2 r1 r2 lan1 lan2; do
  ip netns add "$ns-$site"
  created+=("$ns-$site")
  run "$site" ip link set lo up
done
run h ip addr add 203.0.113.1/32 dev lo
run h sysctl -qw net.ipv4.ip_forward=1
for i in 1 2; do
  r=r$i
  run h ip link add "net$i" type veth peer name wan netns "$ns-$r"
  run "$r" ip link add lan type veth peer name eth0 netns "$ns-$i"
  run h ip addr add "198.18.$i.1/30" dev "net$i"
  run h ip link set "net$i" up
  run "$r" ip addr add "198.18.$i.2/30" dev wan
  run "$r" ip link set wan up
  run "$r" ip route add default via "198.18.$i.1"
  run "$r" ip addr add "172.16.$i.1/24" dev lan
  run "$r" ip link set lan up
  run "$r" sysctl -qw net.ipv4.ip_forward=1
  run "$r" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE
  # Early inbound packets without a NAT binding must not create a local
  # conntrack entry and reserve the tuple before the other agent sends.
  run "$r" iptables -A INPUT -i wan -p udp -j DROP
  run "$r" iptables -A FORWARD -i wan -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP
  run "$i" ip addr add "172.16.$i.2/24" dev eth0
  run "$i" ip link set eth0 up
  run "$i" ip route add default via "172.16.$i.1"
done

wait_for() {
  for _ in {1..50}; do
    if "$@"; then return 0; fi
    sleep 1
  done
  echo "Timed out waiting for $1" >&2
  return 1
}

# Independent transport regression. Run before creating any WireGuard devices.
# The reflector is deliberately lab-only, scoped to the isolated hub namespace.
if [[ -n "$client" ]]; then
  run h python3 -u - >"$tmp/stun.log" 2>&1 <<'PY' &
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("198.18.1.1", 3478))
print("ready")
while True:
    req, addr = s.recvfrom(2048)
    if len(req) != 20 or req[:8] != bytes.fromhex("000100002112a442"):
        continue
    ip = int.from_bytes(socket.inet_aton(addr[0]), "big")
    value = struct.pack("!HHHHI", 32, 8, 1, addr[1] ^ 0x2112, ip ^ 0x2112a442)
    s.sendto(b"\x01\x01\x00\x0c" + req[4:] + value, addr)
    print(addr[0], addr[1])
PY
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/pkey" -out "$tmp/pcert" -days 1 \
    -subj /CN=203.0.113.1 -addext subjectAltName=IP:203.0.113.1 2>/dev/null
  cat > "$tmp/prelay.json" <<JSON
{"Kestrel":{"Endpoints":{"Https":{"Url":"https://203.0.113.1:8444","Certificate":{"Path":"$tmp/pcert","KeyPath":"$tmp/pkey"}}}},
 "VeilRelay":{"Native":{"Tls":"203.0.113.1:8445","Certificate":"$tmp/pcert","PrivateKey":"$tmp/pkey"},
 "Users":[{"Name":"tester","Token":"lab-test","AllowedSites":["west","native","vnet"],"AllowedTargets":["127.0.0.1:12223","net://office"]}],
 "Sites":[{"Id":"west","Token":"lab-agent"},{"Id":"native","Token":"native-agent"},{"Id":"vnet","Token":"vnet-agent","AllowedTargets":["net://office"]}]}}
JSON
  cat > "$tmp/pagent.json" <<JSON
{"VeilAgent":{"SiteId":"west","Token":"lab-agent","RelayUrl":"wss://203.0.113.1:8444/api/v1/stream",
 "E2eToken":"lab-secret","QuicStun":"198.18.1.1:3478","AllowedTargets":["127.0.0.1:12223"]}}
JSON
  cat > "$tmp/pclient.json" <<JSON
{"nodes":{"test":{"server":"wss://203.0.113.1:8444/api/v1/stream","user":"tester",
"site":"west","token":"lab-test","e2eToken":"lab-secret","quicStun":"198.18.1.1:3478",
"local":"127.0.0.1:15556","remote":"127.0.0.1:12223","reconnect":false}}}
JSON
  run h "$dotnet" "$relay/veil-relay.dll" --config "$tmp/prelay.json" >"$tmp/prelay.log" 2>&1 &
  wait_for grep -q 'Now listening' "$tmp/prelay.log"
  wait_for grep -q 'ready' "$tmp/stun.log"
  mkdir "$tmp/payload"
  head -c 1048576 /dev/urandom > "$tmp/payload/data"
  run 2 python3 -m http.server 12223 --bind 127.0.0.1 --directory "$tmp/payload" >"$tmp/phttp.log" 2>&1 &
  run 2 env LD_LIBRARY_PATH="$native" SSL_CERT_FILE="$tmp/pcert" "$dotnet" "$agent/veil-agent.dll" --config "$tmp/pagent.json" >"$tmp/pagent.log" 2>&1 &
  wait_for grep -q 'Agent online' "$tmp/pagent.log"
  run 1 env LD_LIBRARY_PATH="$native" SSL_CERT_FILE="$tmp/pcert" "$dotnet" "$client/veil.dll" --config "$tmp/pclient.json" test >"$tmp/pclient.log" 2>&1 &
  wait_for grep -q 'listening on' "$tmp/pclient.log"
  verify_mode() {
    run 1 curl --noproxy '*' -fsS --max-time 16 http://127.0.0.1:15556/data > "$tmp/preceived"
    cmp "$tmp/payload/data" "$tmp/preceived"
    grep 'tunnel established' "$tmp/pclient.log" | tail -n 1 | grep -F "$1"
  }
  verify_mode 'QUIC punched'
  grep -q '^198.18.1.2 ' "$tmp/stun.log"
  grep -q '^198.18.2.2 ' "$tmp/stun.log"
  run h iptables -I FORWARD -p udp -j DROP
  verify_mode 'relay→west'
  run h iptables -D FORWARD -p udp -j DROP
  # Mapping discovery succeeds, but the QUIC handshake is blackholed.
  run h iptables -I FORWARD -p udp -m length --length 1200:65535 -j DROP
  verify_mode 'relay→west'
  run h iptables -D FORWARD -p udp -m length --length 1200:65535 -j DROP
  run h iptables -I INPUT -p udp --dport 3478 -j DROP
  verify_mode 'relay→west'
  run h iptables -D INPUT -p udp --dport 3478 -j DROP
  verify_mode 'QUIC punched'
  echo "Verified standalone QUIC behind two NATs before WG setup, WSS fallback and direct recovery"
  # Both legs now use raw TLS without HTTP or WebSocket Upgrade.
  sed -e 's|wss://203.0.113.1:8444/api/v1/stream|tls://203.0.113.1:8445|' \
      -e 's/"west"/"native"/' -e 's/lab-agent/native-agent/' "$tmp/pagent.json" >"$tmp/nagent.json"
  sed -e 's|wss://203.0.113.1:8444/api/v1/stream|tls://203.0.113.1:8445|' \
      -e 's/"west"/"native"/' -e 's/15556/15557/' "$tmp/pclient.json" >"$tmp/nclient.json"
  run 2 env LD_LIBRARY_PATH="$native" SSL_CERT_FILE="$tmp/pcert" "$dotnet" "$agent/veil-agent.dll" --config "$tmp/nagent.json" >"$tmp/nagent.log" 2>&1 &
  wait_for grep -q 'Agent online' "$tmp/nagent.log"
  run 1 env LD_LIBRARY_PATH="$native" SSL_CERT_FILE="$tmp/pcert" "$dotnet" "$client/veil.dll" --config "$tmp/nclient.json" test >"$tmp/nclient.log" 2>&1 &
  wait_for grep -q 'listening on' "$tmp/nclient.log"
  verify_native() {
    run 1 curl --noproxy '*' -fsS --max-time 16 http://127.0.0.1:15557/data > "$tmp/nreceived"
    cmp "$tmp/payload/data" "$tmp/nreceived"
    grep 'tunnel established' "$tmp/nclient.log" | tail -n 1 | grep -F "$1"
  }
  verify_native 'QUIC punched'
  run h iptables -I FORWARD -p udp -j DROP
  verify_native 'relay→native'
  grep -q 'using the paired TLS tunnel' "$tmp/nclient.log"
  run h iptables -D FORWARD -p udp -j DROP
  verify_native 'QUIC punched'
  echo "Verified native TLS pairing, QUIC direct, TLS fallback and QUIC recovery behind two NATs"
  # VeilNet runs before creating any WireGuard interface. Use a distinct LAN
  # on each gateway so successful echo requires kernel forwarding in both directions.
  for i in 1 2; do
    run "$i" ip link add vinside type veth peer name vgw netns "$ns-lan$i"
    run "$i" ip addr add "10.61.$i.1/24" dev vinside
    run "$i" ip link set vinside up
    run "$i" sysctl -qw net.ipv4.ip_forward=1
    run "lan$i" ip addr add "10.61.$i.2/24" dev vgw
    run "lan$i" ip link set vgw up
    run "lan$i" ip route add "10.61.$((3-i)).0/24" via "10.61.$i.1"
  done
  cat > "$tmp/vagent.json" <<JSON
{"VeilAgent":{"SiteId":"vnet","Token":"vnet-agent","RelayUrl":"tls://203.0.113.1:8445",
 "E2eToken":"vnet-private","QuicStun":"198.18.1.1:3478","AllowedTargets":["net://office"],
 "VeilNet":{"Interface":"veil0","Address":"10.88.0.2","Peer":"10.88.0.1","Datagrams":true,"InterfaceHoldSeconds":20,
 "LocalSubnets":["10.61.2.0/24"],"RemoteSubnets":["10.61.1.0/24"]}}}
JSON
  cat > "$tmp/vclient.json" <<JSON
{"nodes":{"test":{"server":"tls://203.0.113.1:8445","site":"vnet","user":"tester","token":"lab-test",
 "e2eToken":"vnet-private","quicStun":"198.18.1.1:3478","remote":"net://office","reconnectDelay":1,
 "probeIntervalSeconds":10,"veilNet":{"interface":"veil0","address":"10.88.0.1","peer":"10.88.0.2","interfaceHoldSeconds":20,
 "datagrams":true,"localSubnets":["10.61.1.0/24"],"remoteSubnets":["10.61.2.0/24"]}}}}
JSON
  run 2 env LD_LIBRARY_PATH="$native" SSL_CERT_FILE="$tmp/pcert" "$dotnet" "$agent/veil-agent.dll" --config "$tmp/vagent.json" >"$tmp/vagent.log" 2>&1 &
  wait_for grep -q 'Agent online' "$tmp/vagent.log"
  ip netns exec "$ns-1" env LD_LIBRARY_PATH="$native" SSL_CERT_FILE="$tmp/pcert" "$dotnet" "$client/veil.dll" --config "$tmp/vclient.json" test >"$tmp/vclient.log" 2>&1 &
  vpid=$!
  vmode() { grep 'VeilNet veil0 active' "$tmp/vclient.log" | tail -1 | grep -Fq "$1"; }
  wait_for vmode 'QUIC punched DATAGRAM'
  run 1 ip -d link show veil0 | grep 'mtu 1120'
  run 1 ping -nqc 3 -M do -s 1092 -W 2 10.88.0.2
  run 2 ping -nqc 2 -W 2 10.88.0.1
  if run 1 ping -nqc 1 -M do -s 1093 -W 1 10.88.0.2; then echo 'oversized DF packet escaped'; exit 1; fi
  head -c 16777216 /dev/urandom > "$tmp/payload/bulk"
  run lan2 python3 -m http.server 12224 --bind 10.61.2.2 --directory "$tmp/payload" >"$tmp/vhttp.log" 2>&1 &
  run lan2 python3 -u - >"$tmp/vudp.log" 2>&1 <<'PY' &
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("10.61.2.2",12225))
print("ready")
while True:
    data,addr=s.recvfrom(2048)
    s.sendto(data,addr)
PY
  wait_for grep -q ready "$tmp/vudp.log"
  vcheck() {
    run lan1 ping -nqc 3 -W 2 10.61.2.2
    run lan2 ping -nqc 2 -W 2 10.61.1.2
    run lan1 curl --noproxy '*' -fsS --max-time 45 -w "VeilNet $1 TCP bytes/s %{speed_download} elapsed=%{time_total}\\n" -o "$tmp/vreceived" http://10.61.2.2:12224/bulk
    cmp "$tmp/payload/bulk" "$tmp/vreceived"
    run lan1 python3 - <<'PY'
import socket,os
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(3)
s.connect(("10.61.2.2",12225))
for size in (0,1,1092):
    msg=os.urandom(size)
    s.send(msg)
    assert s.recv(2048)==msg
PY
  }
  vcheck direct
  echo "Verified VeilNet QUIC DATAGRAM through two NATs, virtual peers, MTU and both LANs"
  # A rate cap keeps the same verified file in flight during the latency sample.
  # Check that the transfer is still live after the last ping.
  run lan1 curl --noproxy '*' -fsS --max-time 60 --limit-rate 1M \
    -w 'VeilNet sustained elapsed=%{time_total} bytes=%{size_download}\n' \
    -o "$tmp/sustained" http://10.61.2.2:12224/bulk &
  downloading=$!
  wait_for test -s "$tmp/sustained"
  run lan2 ping -nqc 40 -i 0.2 -W 2 10.61.1.2
  kill -0 "$downloading"
  wait "$downloading"
  cmp "$tmp/payload/bulk" "$tmp/sustained"
  echo "Verified VeilNet sustained TCP with reverse ICMP"
  # Neither endpoint reconnects its TCP socket. Check the payload sequence
  # throughout both relay fallbacks and both upgrades, not just after recovery.
  run lan2 python3 -u - >"$tmp/echo.log" 2>&1 <<'PY' &
import socket
with socket.create_server(("10.61.2.2", 12226)) as listener:
    print("listening")
    peer, _ = listener.accept()
    with peer:
        while data := peer.recv(65536):
            peer.sendall(data)
PY
  wait_for grep -q listening "$tmp/echo.log"
  run lan1 python3 -u - "$tmp/finish" >"$tmp/continuity.log" 2>&1 <<'PY' &
import os, socket, sys, time
with socket.create_connection(("10.61.2.2", 12226), timeout=75) as sock:
    count, gap, last = 0, 0, time.monotonic()
    while True:
        frame = count.to_bytes(8, "big") + os.urandom(4088)
        sock.sendall(frame)
        received = bytearray()
        while len(received) < len(frame):
            part = sock.recv(len(frame) - len(received))
            if not part:
                raise RuntimeError("TCP closed")
            received.extend(part)
        assert received == frame
        now = time.monotonic()
        gap, last = max(gap, now-last), now
        count += 1
        if count == 1:
            print("ready")
        if os.path.exists(sys.argv[1]):
            print(f"SWITCH one TCP connection frames={count} maxEchoGap={gap:.3f}s")
            break
        time.sleep(.1)
PY
  echo_pid=$!
  wait_for grep -q ready "$tmp/continuity.log"
  indexes() { for site in 1 2; do run "$site" ip -o link show veil0 | cut -d: -f1; done; }
  original=$(indexes)
  for cycle in 1 2; do
    start=$SECONDS
    run h iptables -I FORWARD -p udp -j DROP
    wait_for vmode 'via relay'
    echo "VeilNet outage cycle=$cycle fallback=$((SECONDS-start))s"
    test "$(indexes)" = "$original"
    vcheck "relay-$cycle"
    start=$SECONDS
    run h iptables -D FORWARD -p udp -j DROP
    wait_for vmode 'QUIC punched DATAGRAM'
    echo "VeilNet recovery cycle=$cycle upgrade=$((SECONDS-start))s"
    test "$(indexes)" = "$original"
    vcheck "recovered-$cycle"
    test "$(grep -c 'direct path confirmed twice' "$tmp/vclient.log")" -eq "$cycle"
    test "$(run 1 ip route show 10.61.2.0/24 | grep -c 'dev veil0')" -eq 1
    test "$(run 2 ip route show 10.61.1.0/24 | grep -c 'dev veil0')" -eq 1
  done
  touch "$tmp/finish"
  wait "$echo_pid"
  grep '^SWITCH ' "$tmp/continuity.log"
  grep -E 'VeilNet final txPackets=[1-9].*rxPackets=[1-9]' "$tmp/vclient.log"
  test "$(grep -c 'VeilNet final' "$tmp/vclient.log")" -ge 4
  echo "Verified VeilNet TLS fallback on active UDP loss and automatic direct recovery"
  kill -KILL "$vpid"
  wait "$vpid" || true
  gone() { ! run "$1" ip link show veil0 >/dev/null 2>&1; }
  for i in 1 2; do
    wait_for gone "$i"
    test -z "$(run "$i" ip route show "10.61.$((3-i)).0/24")"
    run "$i" ip link del vinside
    ip netns pids "$ns-lan$i" | xargs -r kill
  done
  echo "Verified VeilNet interface and route cleanup after client SIGKILL"
  for site in h 1 2; do
    ip netns pids "$ns-$site" | xargs -r kill
  done
fi

for i in h 1 2; do
  wg genkey > "$tmp/$i"
  wg pubkey < "$tmp/$i" > "$tmp/$i.pub"
  run "$i" ip link add mesh type wireguard
  run "$i" wg set mesh listen-port 51900 private-key "$tmp/$i"
  run "$i" ip link set mesh up
  run "$i" ip link add wg0 type wireguard
  run "$i" wg set wg0 listen-port 51820 private-key "$tmp/$i"
  run "$i" ip link set wg0 up
done
pub() { cat "$tmp/$1.pub"; }
run h ip addr add 10.221.0.254/24 dev mesh
for i in 1 2; do
  j=$((3-i))
  # Unmodified hub-and-spoke fallback plus a client behind each router.
  run "$i" sysctl -qw net.ipv4.ip_forward=1
  run "$i" ip link add inside type veth peer name gw netns "$ns-lan$i"
  run "$i" ip addr add "10.60.$i.1/24" dev inside
  run "$i" ip link set inside up
  run "lan$i" ip addr add "10.60.$i.2/24" dev gw
  run "lan$i" ip link set gw up
  run "lan$i" ip route add default via "10.60.$i.1"
  run h wg set wg0 peer "$(pub "$i")" allowed-ips "10.60.$i.0/24"
  run h ip route add "10.60.$i.0/24" dev wg0
  run "$i" wg set wg0 peer "$(pub h)" endpoint 203.0.113.1:51820 allowed-ips "10.60.$j.0/24" persistent-keepalive 5
  run "$i" ip route add "10.60.$j.0/24" dev wg0 metric 500
  run h wg set mesh peer "$(pub "$i")" allowed-ips "10.221.0.$i/32"
  run "$i" ip addr add "10.221.0.$i/24" dev mesh
  run "$i" wg set mesh peer "$(pub h)" endpoint 203.0.113.1:51900 allowed-ips 10.221.0.254/32 persistent-keepalive 10
  run "$i" wg set mesh peer "$(pub "$j")" allowed-ips "10.221.0.$j/32,10.60.$j.0/24"
  run "$i" ping -nqc 1 -W 3 10.221.0.254
  cat > "$tmp/site$i.json" <<JSON
{"VeilAgent":{"SiteId":"site$i","Token":"lab-$i","RelayUrl":"wss://203.0.113.1:8443/api/v1/stream",
 "E2eToken":"lab-end-to-end","QuicListenAddress":"10.221.0.$i","AllowedTargets":["127.0.0.1:12222"],"Mesh":{"Interface":"mesh","FallbackInterfaces":["wg0","veilfb0"],"Links":[{"PublicKey":"$(pub "$j")","Probe":"10.221.0.$j","Subnet":"10.60.$j.0/24"}]}}}
JSON
done

check_lans() {
  for i in 1 2; do
    run "lan$i" ping -nqc 2 -W 2 "10.60.$((3-i)).2"
  done
}
path_is() {
  for i in 1 2; do
    run "$i" ip route get "10.60.$((3-i)).2" from "10.60.$i.2" iif inside | grep -q "dev $1 " || return 1
  done
}
path_is wg0
check_lans

# A short-lived lab certificate only trusted in these two Agent processes.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key" -out "$tmp/cert" -days 1 \
  -subj /CN=203.0.113.1 -addext subjectAltName=IP:203.0.113.1 2>/dev/null
cat > "$tmp/hub.json" <<JSON
{"Kestrel":{"Endpoints":{"Https":{"Url":"https://203.0.113.1:8443","Certificate":{"Path":"$tmp/cert","KeyPath":"$tmp/key"}}}},
 "VeilRelay":{"Users":[{"Name":"tester","Token":"lab-test","AllowedSites":["site2"],"AllowedTargets":["127.0.0.1:12222"]}],"Sites":[{"Id":"site1","Token":"lab-1","WgPublicKey":"$(pub 1)"},
 {"Id":"site2","Token":"lab-2","WgPublicKey":"$(pub 2)"}],"Mesh":{"Interface":"mesh","Pairs":[{"A":"site1","B":"site2"}]}}}
JSON
run h "$dotnet" "$relay/veil-relay.dll" --config "$tmp/hub.json" > "$tmp/hub.log" 2>&1 &
start_agent() {
  run "$1" env LD_LIBRARY_PATH="$native" Logging__LogLevel__Default=Debug SSL_CERT_FILE="$tmp/cert" "$dotnet" "$agent/veil-agent.dll" --config "$tmp/site$1.json" >> "$tmp/$1.log" 2>&1 &
}
start_agent 1
start_agent 2
for i in 1 2; do
  wait_for grep -qi 'reachable=true' "$tmp/$i.log"
  run "$i" ping -nqc 2 -W 1 "10.221.0.$((3-i))"
  run "$i" ping -nqc 1 -W 1 10.221.0.254
done
echo 'Mesh direct and hub paths verified behind two NATs'

wait_for path_is mesh
# Prove neither LAN needs the forwarding service on the WireGuard hub.
run h iptables -I FORWARD -i wg0 -j DROP
check_lans
run h iptables -D FORWARD -i wg0 -j DROP
echo "Both LANs selected direct routes with hub WG forwarding blocked"

# Use the actual packaged client. WSS stays up, first with a QUIC-capable WG
# path and then with only QUIC dropped inside the tunnel (ICMP probes stay up).
if [[ -n "$client" ]]; then
  run 2 python3 -m http.server 12222 --bind 127.0.0.1 --directory "$client" >"$tmp/echo.log" 2>&1 &
  cat > "$tmp/client.json" <<JSON
{"nodes":{"test":{"server":"wss://203.0.113.1:8443/api/v1/stream","user":"tester",
"site":"site2","token":"lab-test","e2eToken":"lab-end-to-end","quicAddress":"10.221.0.2",
"local":"127.0.0.1:15555","remote":"127.0.0.1:12222","reconnect":false}}}
JSON
  run 1 env LD_LIBRARY_PATH="$native" SSL_CERT_FILE="$tmp/cert" "$dotnet" "$client/veil.dll" --config "$tmp/client.json" test >"$tmp/client.log" 2>&1 &
  wait_for grep -q 'listening on' "$tmp/client.log"
  get_file() {
    run 1 curl --noproxy '*' -fsS --max-time 12 http://127.0.0.1:15555/veil.dll > "$tmp/received"
    cmp "$client/veil.dll" "$tmp/received"
  }
  get_file
  grep -q 'QUIC direct (e2e)' "$tmp/client.log"
  run 2 iptables -I INPUT -i mesh -p udp -j DROP
  get_file
  grep -q 'using the paired WSS tunnel' "$tmp/client.log"
  run 2 iptables -D INPUT -i mesh -p udp -j DROP
  echo "Verified WSS authorization, QUIC over direct WG, and WSS fallback on UDP loss"
fi

# Remove just the peer path. The control channel and the hub WG peer stay up.
run h iptables -I FORWARD -p udp --dport 51900 -j DROP
wait_for path_is wg0
check_lans
echo "Both LANs fell back after direct packet loss"
run h iptables -D FORWARD -p udp --dport 51900 -j DROP
wait_for path_is mesh
check_lans

# Simulate a systemd ExecStopPost on a killed agent, then restart it.
agent_pid=$(ip netns pids "$ns-1" | while read -r pid; do
  if grep -zFxq -- "$agent/veil-agent.dll" "/proc/$pid/cmdline"; then echo "$pid"; fi
done)
[[ "$agent_pid" =~ ^[0-9]+$ ]] || { echo "Expected one lab agent in site 1" >&2; exit 1; }
kill -KILL "$agent_pid"
run 1 ip -4 route del 10.60.2.0/24 dev mesh metric 42 proto 242
run 1 ip route get 10.60.2.2 from 10.60.1.2 iif inside | grep -q 'dev wg0 '
start_agent 1
wait_for path_is mesh
check_lans
echo "Verified cleanup hook and recovery after SIGKILL"

# Optional M12 drill: verify real HTTPS/H2 VeilNet fallback (metric 500) before tearing down the hub.
# Enable explicitly with VEIL_TEST_H2_FALLBACK=1 on disposable runners with /dev/net/tun.
if [[ "${VEIL_TEST_H2_FALLBACK:-}" == "1" && -n "$client" ]]; then
  echo "Running optional WG Mesh + H2 VeilNet fallback drill (metric 42 / metric 500)"
  run 1 test -e /dev/net/tun
  run 2 test -e /dev/net/tun
  # The standalone transport phase stopped the relay on 8444. The mesh hub uses 8443.
  run h "$dotnet" "$relay/veil-relay.dll" --config "$tmp/prelay.json" >"$tmp/h2-relay.log" 2>&1 &
  wait_for grep -q 'Now listening' "$tmp/h2-relay.log"
  cat > "$tmp/h2-vnet-agent.json" <<JSON
{"VeilAgent":{"SiteId":"vnet","Token":"vnet-agent","RelayUrl":"h2://203.0.113.1:8444/api/v1/stream",
 "E2eToken":"lab-vnet-e2e","AllowedTargets":["net://office"],
 "VeilNet":{"Interface":"veilfb0","Address":"10.89.0.2","Peer":"10.89.0.1",
  "LocalSubnets":["10.60.2.0/24"],"RemoteSubnets":["10.60.1.0/24"],"Mtu":1120,"RouteMetric":500}}}
JSON
  cat > "$tmp/h2-vnet-client.json" <<JSON
{"nodes":{"vnet":{"server":"h2://203.0.113.1:8444/api/v1/stream","user":"tester","site":"vnet",
 "token":"lab-test","e2eToken":"lab-vnet-e2e","remote":"net://office","connectionMode":"relay-only",
 "veilNet":{"interface":"veilfb0","address":"10.89.0.1","peer":"10.89.0.2",
  "localSubnets":["10.60.1.0/24"],"remoteSubnets":["10.60.2.0/24"],"mtu":1120,"routeMetric":500}}}}
JSON
  # Hand metric 500 to VeilNet so the original wg0 route cannot carry this probe.
  for i in 1 2; do
    run "$i" ip -4 route del "10.60.$((3-i)).0/24" dev wg0 metric 500
  done
  run 2 env LD_LIBRARY_PATH="$native" SSL_CERT_FILE="$tmp/pcert" "$dotnet" "$agent/veil-agent.dll" --config "$tmp/h2-vnet-agent.json" >"$tmp/h2-vnet-agent.log" 2>&1 &
  wait_for grep -q 'Agent online' "$tmp/h2-vnet-agent.log"
  ip netns exec "$ns-1" env LD_LIBRARY_PATH="$native" SSL_CERT_FILE="$tmp/pcert" "$dotnet" "$client/veil.dll" --config "$tmp/h2-vnet-client.json" vnet >"$tmp/h2-vnet-client.log" 2>&1 &
  h2pid=$!
  wait_for grep -q 'VeilNet veilfb0 active via relay' "$tmp/h2-vnet-client.log"
  run 1 ip -4 route show exact 10.60.2.0/24 | grep -q 'dev veilfb0 .*metric 500'
  run 2 ip -4 route show exact 10.60.1.0/24 | grep -q 'dev veilfb0 .*metric 500'
  wait_for path_is mesh
  run h iptables -I FORWARD -p udp --dport 51900 -j DROP
  wait_for path_is veilfb0
  check_lans
  run h iptables -D FORWARD -p udp --dport 51900 -j DROP
  wait_for path_is mesh
  check_lans
  echo "Verified both LANs switched from mesh to H2 VeilNet and back"

  # Restore the original fallback for the independent control-loss test.
  kill -TERM "$h2pid"
  wait "$h2pid" || true
  h2_gone() { ! run "$1" ip link show veilfb0 >/dev/null 2>&1; }
  for i in 1 2; do
    wait_for h2_gone "$i"
    run "$i" ip -4 route add "10.60.$((3-i)).0/24" dev wg0 metric 500
  done
  wait_for path_is mesh
fi

# Control loss must revoke only the preferred routes.
for pid in $(ip netns pids "$ns-h"); do
  if grep -zFxq -- "$relay/veil-relay.dll" "/proc/$pid/cmdline"; then kill "$pid"; fi
done
wait_for path_is wg0
check_lans
echo "Control loss restored the original routes"
