#!/bin/sh
set -eu
role=@ROLE@
base=/opt/veilnet-$role
service=/etc/init.d/veilnet-$role
[ "$(id -u)" = 0 ] && [ ! -L "$base" ] && [ "$(cat "$base/.veilnet-role")" = "$role" ] || exit 1
if [ -S /var/run/ubus/ubus.sock ]; then
    "$service" stop
    "$service" disable
else
    # Offline rootfs: leave unrelated init links untouched.
    rm -f "/etc/rc.d/S96veilnet-$role" "/etc/rc.d/K10veilnet-$role"
fi
rm -f "$service"
rm -rf "$base"
echo "Removed $role. Preserved /etc/veilnet/$role.json"
