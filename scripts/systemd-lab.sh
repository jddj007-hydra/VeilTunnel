#!/usr/bin/env bash
# Disposable systemd runners only. Use the released units with a private
# runtime prefix and a network namespace for each end of the test pair.
set -euo pipefail
src=$1 rid=$2 ns=$3
stage=$(mktemp -d /opt/veil-ci-XXXXXXXX)
tag=${stage##*/}
units=("$tag-agent.service" "$tag-client.service")
cleanup() {
  status=$?
  set +e
  if ((status)); then journalctl --no-pager -n 60 -u "${units[0]}" -u "${units[1]}"; fi
  systemctl stop "${units[@]}"
  for unit in "${units[@]}"; do rm -f "/run/systemd/system/$unit"; done
  systemctl daemon-reload
  rm -rf "$stage"
}
trap cleanup EXIT
# PrivateTmp hides the original lab directory from the service processes.
install -m 644 "$src/relay.crt" "$stage/relay.crt"
for role in agent client; do
  site=a
  if [[ $role == client ]]; then site=b; fi
  cp -R "$src/veilnet-$role-$rid" "$stage/veilnet-$role"
  install -m 600 "$src/$role.json" "$stage/$role.json"
  sed -e "s|/opt/|$stage/|g" -e "s|/etc/veilnet/|$stage/|g" \
      -e "s|/run/veilnet-|/run/$tag-|g" -e "s|RuntimeDirectory=veilnet-|RuntimeDirectory=$tag-|g" \
      -e "/^\[Service\]/a NetworkNamespacePath=/run/netns/$ns-$site" \
      -e "/^\[Service\]/a Environment=SSL_CERT_FILE=$stage/relay.crt" \
      "deploy/multisite/veilnet-$role.service" >"/run/systemd/system/$tag-$role.service"
done
systemctl daemon-reload
systemctl start "${units[@]}"
check() {
  ip netns exec "$ns-b" "$stage/veilnet-client/bin/veil" net-status --config "$stage/client.json" &&
    ip netns exec "$ns-a" "$stage/veilnet-agent/bin/veil-agent" net-status --config "$stage/agent.json"
}
for _ in {1..25}; do if check >/dev/null; then break; fi; sleep 1; done
check
ip netns exec "$ns-b" ping -nqc 3 -W 2 10.87.0.1
systemctl stop "${units[@]}"
for site in a b; do
  if ip netns exec "$ns-$site" ip link show veil0 >/dev/null 2>&1; then exit 1; fi
done
echo "Verified systemd pair, active addresses, ping and TUN teardown"
