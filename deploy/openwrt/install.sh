#!/bin/sh
# Install one role without touching existing config, service state, routing or firewall.
set -eu
umask 077
cd "$(dirname "$0")"
role=@ROLE@
base=/opt/veilnet-$role
service=/etc/init.d/veilnet-$role
fail() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] && [ -f /etc/openwrt_release ] || fail 'run as root on OpenWrt'
case "$(uname -m)" in
    @MACHINE@) ;;
    *) fail 'wrong gateway architecture';;
esac
[ -f /lib/ld-musl-@MACHINE@.so.1 ] || fail 'musl loader required'
sha256sum -c SHA256SUMS >/dev/null || fail 'invalid package checksums'
for path in "$base" "$service"; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || fail "$path exists, remove the installed role first"
done
[ ! -L /etc/veilnet ] || fail 'refusing symlink configuration directory'
mkdir -p /opt /etc/veilnet
mkdir "$base"
trap 'rm -rf "$base"' EXIT
cp -R bin "$base/"
cp check.sh remove.sh "$base/"
chmod 700 "$base/check.sh" "$base/remove.sh" "$base/bin/veil-dgram"
echo "$role" >"$base/.veilnet-role"
cp veilnet.init "$service"
chmod 700 "$service"
trap - EXIT
echo "Installed $role. Create /etc/veilnet/$role.json (0600) then run $service check. Service remains disabled."
