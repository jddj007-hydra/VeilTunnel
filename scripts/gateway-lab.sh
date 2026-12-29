#!/usr/bin/env bash
# Disposable CI runner only. Everything is isolated from the host network.
set -euo pipefail
out=$(realpath "$1")
rid=$2
dotnet=$3
relay=$4
root=${5:-}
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
  if [[ -n $(find "$tmp/$name" \( ! -uid 0 -o ! -gid 0 -o -perm /022 \) -print -quit) ]]; then
    echo "Invalid owner or writable by group/others in $name" >&2
    exit 1
  fi
  (cd "$tmp/$name"; sha256sum -c SHA256SUMS >/dev/null)
done
for n in a b; do ip netns add "$ns-$n"; run "$n" ip link set lo up; done
run a ip link add near type veth peer name far netns "$ns-b"
run a ip address add 172.28.91.1/30 dev near
run b ip address add 172.28.91.2/30 dev far
run a ip link set near up
run b ip link set far up
umask 077
# Only the lab endpoints trust this short-lived certificate. The key stays with the relay.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=172.28.91.1 \
  -addext subjectAltName=IP:172.28.91.1 -keyout "$tmp/relay.key" -out "$tmp/relay.crt" 2>/dev/null
cat > "$tmp/relay.json" <<JSON
{"VeilRelay":{"Native":{"Tls":"172.28.91.1:18489","Certificate":"$tmp/relay.crt","PrivateKey":"$tmp/relay.key"},
"Users":[{"Name":"lab","Token":"lab-client","AllowedSites":["arm"],"AllowedTargets":["net://lab"]}],
"Sites":[{"Id":"arm","Token":"lab-agent","AllowedTargets":["net://lab"]}]}}
JSON
cat > "$tmp/agent.json" <<'JSON'
{"VeilAgent":{"SiteId":"arm","Token":"lab-agent","RelayUrl":"tls://172.28.91.1:18489","E2eToken":"test-private-key",
"QuicListenAddress":"172.28.91.1","AllowedTargets":["net://lab"],
"VeilNet":{"Address":"10.87.0.1","Peer":"10.87.0.2","Datagrams":true}}}
JSON
cat > "$tmp/client.json" <<'JSON'
{"nodes":{"gateway":{"site":"arm","user":"lab","token":"lab-client","server":"tls://172.28.91.1:18489",
"remote":"net://lab","e2eToken":"test-private-key","quicAddress":"172.28.91.1","connectionMode":"direct-only",
"reconnect":true,"reconnectDelay":1,"veilNet":{"address":"10.87.0.2","peer":"10.87.0.1","datagrams":true}}}}
JSON
run a "$dotnet" "$relay/veil-relay.dll" --config "$tmp/relay.json" --urls http://127.0.0.1:18090 >"$tmp/relay.log" 2>&1 &
wait_for grep -q 'Now listening' "$tmp/relay.log"
agent=(env SSL_CERT_FILE="$tmp/relay.crt" "$tmp/veilnet-agent-$rid/bin/veil-agent" --config "$tmp/agent.json")
client=(env SSL_CERT_FILE="$tmp/relay.crt" "$tmp/veilnet-client-$rid/bin/veil" --config "$tmp/client.json" gateway)
if [[ -n $root ]]; then
  sed 's/192.0.2.10/198.51.100.10/g' deploy/multisite/topology.example.json >"$tmp/site-plan.json"
  python3 -B deploy/multisite/manage.py "$tmp/site-plan.json" "$tmp/mesh"
  install -m 644 "$tmp/relay.crt" "$root/tmp/relay.crt"
  ow=(chroot "$root" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root DOTNET_EnableDiagnostics=0 SSL_CERT_FILE=/tmp/relay.crt)
  for role in agent client; do
    name="veilnet-$role-$rid"
    cp -R "$tmp/$name" "$root/tmp/$name"
    "${ow[@]}" /bin/sh "/tmp/$name/install.sh"
    if "${ow[@]}" /bin/sh "/tmp/$name/install.sh" >/dev/null 2>&1; then exit 1; fi
    cfg="$root/etc/veilnet/$role.json"
    install -m 600 "$tmp/$name/$role.example.json" "$cfg"
    if "${ow[@]}" "/etc/init.d/veilnet-$role" check >/dev/null 2>&1; then exit 1; fi
    site=home
    if [[ $role == agent ]]; then site=lab; fi
    install -m 600 "$tmp/mesh/$site/$role.json" "$cfg"
    "${ow[@]}" "/etc/init.d/veilnet-$role" check
    install -m 644 "$tmp/$role.json" "$cfg"
    if "${ow[@]}" "/etc/init.d/veilnet-$role" check >/dev/null 2>&1; then exit 1; fi
    chmod 600 "$cfg"
    "${ow[@]}" "/etc/init.d/veilnet-$role" check
  done
  agent=("${ow[@]}" /opt/veilnet-agent/bin/veil-agent --config /etc/veilnet/agent.json)
  client=("${ow[@]}" /opt/veilnet-client/bin/veil --config /etc/veilnet/client.json up)
fi
ip netns exec "$ns-a" "${agent[@]}" >"$tmp/agent.log" 2>&1 &
agent_pid=$!
wait_for grep -q 'Agent online' "$tmp/agent.log"
ip netns exec "$ns-b" "${client[@]}" >"$tmp/client.log" 2>&1 &
pid=$!
wait_for grep -q 'active via QUIC direct DATAGRAM' "$tmp/client.log"
run a ping -nqc 3 -s 1092 -M do -W 2 10.87.0.2
run b ping -nqc 3 -s 1092 -M do -W 2 10.87.0.1
head -c 4194304 /dev/urandom > "$tmp/bulk"
mkdir "$tmp/http"
mv "$tmp/bulk" "$tmp/http/"
run a python3 -u -m http.server 12224 --bind 10.87.0.1 --directory "$tmp/http" >"$tmp/http.log" 2>&1 &
wait_for grep -q 'Serving HTTP' "$tmp/http.log"
run b curl --noproxy '*' --retry 4 --retry-connrefused -fsS --max-time 20 http://10.87.0.1:12224/bulk -o "$tmp/copy"
cmp "$tmp/http/bulk" "$tmp/copy"
grep -E 'VmRSS|VmHWM' /proc/"$pid"/status
kill -TERM "$pid"
wait "$pid" || true
gone() { ! run "$1" ip link show veil0 >/dev/null 2>&1; }
wait_for gone a
wait_for gone b
kill -TERM "$agent_pid"
wait "$agent_pid" || true
if [[ -n $root ]]; then
  for role in agent client; do
    "${ow[@]}" /bin/sh "/opt/veilnet-$role/remove.sh"
    cmp "$tmp/$role.json" "$root/etc/veilnet/$role.json"
    test ! -e "$root/etc/init.d/veilnet-$role"
    test ! -e "$root/opt/veilnet-$role"
  done
  echo "Verified OpenWrt $rid install, multi-peer preflight, permission checks and config retention"
else
  bash scripts/systemd-lab.sh "$tmp" "$rid" "$ns"
fi
echo "Verified $rid native $(uname -m) TUN, QUIC DATAGRAM, bidirectional ping, 4 MiB TCP and cleanup"
