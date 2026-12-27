#!/usr/bin/env bash
# Build one self-contained Client and one Agent. No system installation.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
rid=${1:?usage: publish-gateway.sh linux[-musl]-arm64|linux[-musl]-x64 [output directory]}
case "$rid" in
  linux-arm64|linux-musl-arm64) arch=arm64; machine=aarch64 ;;
  linux-x64|linux-musl-x64) arch=amd64; machine=x86_64 ;;
  *) echo "Unsupported RID: $rid" >&2; exit 2 ;;
esac
extra=()
if [[ $rid == linux-musl-* ]]; then
  extra+=(-p:InvariantGlobalization=true)
fi
out=${2:-"$root/artifacts/gateways"}
mkdir -p "$out"
out=$(cd "$out" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
CGO_ENABLED=0 GOARCH="$arch" GOOS=linux go build -C "$root/tools/veil-dgram" \
  -trimpath -mod=readonly -buildvcs=false -ldflags="-s -w" -o "$stage/veil-dgram" .
# Keep operator guides and the topology template readable offline. Link to the
# corresponding checkout for developer-only workflows, test code and lab scripts.
revision=${GITHUB_SHA:-}
if [[ -z $revision && -e $root/.git ]]; then
  revision=$(git -C "$root" rev-parse --verify HEAD 2>/dev/null || true)
fi
if [[ ! $revision =~ ^[[:xdigit:]]{40}$ ]]; then revision=main; fi
source_url="https://github.com/jddj007-hydra/VeilTunnel/blob/$revision"
for component in Agent Client; do
  role=${component,,}
  name="veilnet-$role-$rid"
  path="$stage/$name"
  dotnet publish "$root/src/Veil.$component" -c Release -r "$rid" --self-contained true \
    -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true \
    "${extra[@]}" -p:DebugType=None -p:DebugSymbols=false -o "$path/bin"
  install -m 755 "$stage/veil-dgram" "$path/bin/veil-dgram"
  app=veil
  if [[ $role == agent ]]; then app=veil-agent; fi
  for bin in "$path/bin/$app" "$path/bin/veil-dgram"; do
    if [[ $arch == arm64 ]]; then readelf -h "$bin" | grep 'Machine:.*AArch64'
    else readelf -h "$bin" | grep 'Machine:.*X86-64'; fi
  done
  if [[ $rid == linux-musl-* ]]; then
    for file in install.sh check.sh remove.sh veilnet.init; do
      sed -e "s/@ROLE@/$role/g" -e "s/@MACHINE@/$machine/g" "$root/deploy/openwrt/$file" > "$path/$file"
      chmod 755 "$path/$file"
    done
    readelf -l "$path/bin/$app" | grep "ld-musl-$machine.so.1"
  fi
  cp "$root/LICENSE" "$root/deploy/multisite/topology.example.json" "$path/"
  for doc in operations multisite relay-transports veilnet gateways reverse-relay mesh quic-direct; do
    sed -e 's|(\.\./deploy/multisite/topology\.example\.json)|(topology.example.json)|g' \
        -e "s|(\.\./|($source_url/|g" "$root/docs/$doc.md" > "$path/$doc.md"
  done
  cp "$root/samples/veilnet.$role.example.json" "$path/$role.example.json"
  (cd "$path"; find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >SHA256SUMS)
  # Root extraction must not grant a build runner's UID control of a gateway.
  tar --numeric-owner --owner=0 --group=0 --mode=go-w -C "$stage" -czf "$out/$name.tar.gz" "$name"
  (cd "$out"; sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")
  du -sh "$path" "$out/$name.tar.gz"
done
