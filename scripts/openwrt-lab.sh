#!/usr/bin/env bash
# Run under unshare --mount --propagation private on an ephemeral CI host.
# Network namespaces and the TUN kernel driver come from the Linux runner.
set -euo pipefail
out=$1
arch=$2
dotnet=$3
relay=$4
case "$arch:$(uname -m)" in
  arm64:aarch64) target=armsr/armv8; hash=b9e784570872f0c3875d75c54eba842fa6f8a9fb2503897080db240fff6431a3 ;;
  x64:x86_64) target=x86/64; hash=e7f8ab84eef55c7eb23492de7b0517dbc23fbedaa4abbb680fe64720c309dc03 ;;
  *) echo "Expected a native $arch machine"; exit 1 ;;
esac
work=$(mktemp -d)
root="$work/root"
mkdir "$root"
cleanup() {
  local code=$?
  set +e
  for fs in dev sys proc; do
    if mountpoint -q "$root/$fs"; then umount -l "$root/$fs" || exit 1; fi
  done
  rm -rf "$work"
  return "$code"
}
trap cleanup EXIT
url="https://downloads.openwrt.org/releases/24.10.4/targets/$target/openwrt-24.10.4-${target//\//-}-rootfs.tar.gz"
curl --retry 4 -fsSL "$url" -o "$work/root.tar.gz"
echo "$hash  $work/root.tar.gz" | sha256sum -c -
tar -C "$root" -xzf "$work/root.tar.gz"
for fs in proc sys dev; do
  mkdir -p "$root/$fs"
  mount --bind "/$fs" "$root/$fs"
done
cp -L /etc/resolv.conf "$root/tmp/resolv.conf"
mkdir -p "$root/tmp/run" "$root/tmp/lock" "$root/tmp/opkg-lists"
# Keep signature validation enabled. kmod-tun is already supplied by the host.
sed -i -E '/^src\/gz openwrt_(core|base) /!d' "$root/etc/opkg/distfeeds.conf"
ow() { chroot "$root" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$@"; }
ow cat /etc/openwrt_release
for i in 1 2 3; do
  if ow opkg update && ow opkg install libstdcpp6 libopenssl3 zlib ip-full; then break; fi
  if ((i == 3)); then exit 1; fi
  sleep 3
done
bash scripts/gateway-lab.sh "$out" "linux-musl-$arch" "$dotnet" "$relay" "$root"
