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
exe=veil
[ "$role" != agent ] || exe=veil-agent
DOTNET_EnableDiagnostics=0 "$base/bin/$exe" net-check --config "$config" || fail 'gateway preflight failed'
echo "VeilNet $role prerequisites OK"
