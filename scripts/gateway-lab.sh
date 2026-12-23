#!/usr/bin/env bash
# Disposable CI runner only. Everything is isolated from the host network.
set -euo pipefail
out=$(realpath "$1")
rid=$2
dotnet=$3
relay=$4
tmp=$(mktemp -d)
ns="vg-$$"
cleanup() {
  code=$?
  set +e
  if ((code)); then tail -n 35 "$tmp"/*.log; fi
  for n in a b; do
    ip netns pids "$ns-$n" 2>/dev/null | xargs -r kill
    ip netns del "$ns-$n" 2>/dev/null
  done
  rm -rf "$tmp"
}
trap cleanup EXIT
run() { local n=$1; shift; ip netns exec "$ns-$n" "$@"; }
wait_for() {
  for _ in {1..35}; do
    if "$@"; then return 0; fi
    sleep 1
  done
  echo "Timed out waiting for $*" >&2
  return 1
}
for role in agent client; do
  name="veilnet-$role-$rid"
  (cd "$out"; sha256sum -c "$name.tar.gz.sha256"; tar -C "$tmp" -xzf "$name.tar.gz")
  (cd "$tmp/$name"; sha256sum -c SHA256SUMS >/dev/null)
done
for n in a b; do ip netns add "$ns-$n"; run "$n" ip link set lo up; done
run a ip link add near type veth peer name far netns "$ns-b"
run a ip address add 172.28.91.1/30 dev near
run b ip address add 172.28.91.2/30 dev far
run a ip link set near up
run b ip link set far up
cat > "$tmp/relay.json" <<'JSON'
{"VeilRelay":{"Native":{"Tcp":"172.28.91.1:18489"},
"Users":[{"Name":"lab","Token":"lab-client","AllowedSites":["arm"],"AllowedTargets":["net://lab"]}],
"Sites":[{"Id":"arm","Token":"lab-agent","AllowedTargets":["net://lab"]}]}}
JSON
cat > "$tmp/agent.json" <<'JSON'
{"VeilAgent":{"SiteId":"arm","Token":"lab-agent","RelayUrl":"tcp://172.28.91.1:18489","E2eToken":"test-private-key",
"QuicListenAddress":"172.28.91.1","AllowedTargets":["net://lab"],
"VeilNet":{"Address":"10.87.0.1","Peer":"10.87.0.2","Datagrams":true}}}
JSON
cat > "$tmp/client.json" <<'JSON'
{"nodes":{"lab":{"site":"arm","user":"lab","token":"lab-client","server":"tcp://172.28.91.1:18489",
"remote":"net://lab","e2eToken":"test-private-key","quicAddress":"172.28.91.1","connectionMode":"direct-only",
"reconnect":false,"veilNet":{"address":"10.87.0.2","peer":"10.87.0.1","datagrams":true}}}}
JSON
run a "$dotnet" "$relay/veil-relay.dll" --config "$tmp/relay.json" --urls http://127.0.0.1:18090 >"$tmp/relay.log" 2>&1 &
wait_for grep -q 'Now listening' "$tmp/relay.log"
run a "$tmp/veilnet-agent-$rid/bin/veil-agent" --config "$tmp/agent.json" >"$tmp/agent.log" 2>&1 &
wait_for grep -q 'Agent online' "$tmp/agent.log"
ip netns exec "$ns-b" "$tmp/veilnet-client-$rid/bin/veil" --config "$tmp/client.json" lab >"$tmp/client.log" 2>&1 &
pid=$!
wait_for grep -q 'active via QUIC direct DATAGRAM' "$tmp/client.log"
run a ping -nqc 3 -s 1092 -M do -W 2 10.87.0.2
run b ping -nqc 3 -s 1092 -M do -W 2 10.87.0.1
head -c 4194304 /dev/urandom > "$tmp/bulk"
run a python3 -m http.server 12224 --bind 10.87.0.1 --directory "$tmp" >"$tmp/http.log" 2>&1 &
run b curl --noproxy '*' --retry 4 --retry-connrefused -fsS --max-time 20 http://10.87.0.1:12224/bulk -o "$tmp/copy"
cmp "$tmp/bulk" "$tmp/copy"
grep -E 'VmRSS|VmHWM' /proc/"$pid"/status
kill -TERM "$pid"
wait "$pid" || true
gone() { ! run "$1" ip link show veil0 >/dev/null 2>&1; }
wait_for gone a
wait_for gone b
echo "Verified $rid native $(uname -m) TUN, QUIC DATAGRAM, bidirectional ping, 4 MiB TCP and cleanup"
