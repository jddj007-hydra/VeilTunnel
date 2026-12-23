#!/bin/sh
set -eu
role=@ROLE@
base=/opt/veilnet-$role
config=/etc/veilnet/$role.json
fail() { echo "VeilNet $role: $*" >&2; exit 1; }
[ -c /dev/net/tun ] || fail 'missing /dev/net/tun (kmod-tun)'
[ -x /sbin/ip ] || [ -x /usr/sbin/ip ] || [ -x /usr/bin/ip ] || fail 'install ip-full'
[ -x "$base/bin/veil-dgram" ] || fail 'missing veil-dgram'
command -v jsonfilter >/dev/null || fail 'install jsonfilter'
[ -f "$config" ] && [ ! -L "$config" ] || fail "create $config"
# Base OpenWrt includes BusyBox ls but not necessarily stat.
set -- $(ls -nd "$config")
case "$1:$3" in
    -rw-------:0|-r--------:0) ;;
    *) fail "require root-owned 0600 or 0400 $config";;
esac
if grep -Eq '<(user|site|private-e2e)-secret>|relay[.]example[.]com|192[.]0[.]2[.]10:3478' "$config"; then
    fail 'replace sample credentials, relay and STUN addresses'
fi
get() { jsonfilter -i "$config" -e "@.$1" 2>/dev/null || true; }
required() { [ -n "$(get "$1")" ] || fail "missing $1"; }
if [ "$role" = agent ]; then
    for key in RelayUrl SiteId E2eToken VeilNet.Address VeilNet.Peer; do required "VeilAgent.$key"; done
    [ -n "$(get VeilAgent.Token)$(get VeilAgent.TokenFile)" ] || fail 'missing site credential'
    get 'VeilAgent.AllowedTargets[*]' | grep -Eq '^net://[A-Za-z0-9_-]+$' || fail 'missing explicit net:// target'
    exe=veil-agent
else
    for key in server site veilNet.address veilNet.peer; do required "nodes.gateway.$key"; done
    [ -n "$(get nodes.gateway.token)$(get nodes.gateway.tokenFile)" ] || fail 'missing user credential'
    [ -n "$(get nodes.gateway.e2eToken)$(get nodes.gateway.e2eTokenFile)" ] || fail 'missing E2E credential'
    get nodes.gateway.remote | grep -Eq '^net://[A-Za-z0-9_-]+$' || fail 'expected net:// target'
    exe=veil
fi
DOTNET_EnableDiagnostics=0 "$base/bin/$exe" --help >/dev/null || fail 'runtime startup failed'
echo "VeilNet $role prerequisites OK"
