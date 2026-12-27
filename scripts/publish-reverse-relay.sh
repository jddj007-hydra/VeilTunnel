#!/usr/bin/env bash
# Publish Mode D Reverse Relay bundles (Relay, Agent, Client).
# Set VEILNET=true to include Linux and Windows amd64 QUIC DATAGRAM helpers (Go 1.26+).
# Usage:
#   ./scripts/publish-reverse-relay.sh                  # framework-dependent (small)
#   SELF_CONTAINED=true ./scripts/publish-reverse-relay.sh  # self-contained (zero .NET prereq on target)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/artifacts/dist}"
SC="${SELF_CONTAINED:-false}"
EXTRA_ARGS=()
if [[ "${NO_RESTORE:-false}" == "true" ]]; then
  EXTRA_ARGS+=(--no-restore)
fi

mkdir -p "$OUT"

pub() {
  local proj="$1" rid="$2" dest="$3" single="${4:-false}"
  echo "→ publish $(basename "$proj") ($rid, self-contained=$SC) → $dest"
  rm -rf "$dest"
  local args=(
    "$proj"
    -c Release
    -r "$rid"
    --self-contained "$SC"
    -o "$dest"
    --nologo
  )
  if [[ "$single" == "true" ]]; then
    args+=(/p:PublishSingleFile=true)
  fi
  if (( ${#EXTRA_ARGS[@]} > 0 )); then
    args+=("${EXTRA_ARGS[@]}")
  fi
  dotnet publish "${args[@]}"
}

# 1) Public Relay (Linux VPS)
pub "$ROOT/src/Veil.Relay/Veil.Relay.csproj" linux-x64 "$OUT/relay-linux-x64" false
mkdir -p "$OUT/relay-linux-x64/deploy"
cp "$ROOT/src/Veil.Relay/deploy/"* "$OUT/relay-linux-x64/deploy/"

# 2) Customer Server Agent (Windows Service + Linux systemd)
pub "$ROOT/src/Veil.Agent/Veil.Agent.csproj" win-x64 "$OUT/agent-win-x64/agent" false
cp "$ROOT/src/Veil.Agent/deploy/install-windows-service.ps1" "$OUT/agent-win-x64/"
cp "$ROOT/src/Veil.Agent/deploy/uninstall-windows-service.ps1" "$OUT/agent-win-x64/"

pub "$ROOT/src/Veil.Agent/Veil.Agent.csproj" linux-x64 "$OUT/agent-linux-x64" false
mkdir -p "$OUT/agent-linux-x64/deploy"
cp "$ROOT/src/Veil.Agent/deploy/veil-agent.service" "$OUT/agent-linux-x64/deploy/"

# 3) Customer / Ops Client (Windows RDP launcher + Linux CLI)
pub "$ROOT/src/Veil.Client/Veil.Client.csproj" win-x64 "$OUT/client-win-x64" true
cp "$ROOT/scripts/launch-rdp.cmd" "$OUT/client-win-x64/"
cp "$ROOT/samples/veil.relay.client.config.example.json" "$OUT/client-win-x64/veil.json.example"

pub "$ROOT/src/Veil.Client/Veil.Client.csproj" linux-x64 "$OUT/client-linux-x64" true
cp "$ROOT/samples/veil.relay.client.config.example.json" "$OUT/client-linux-x64/veil.json.example"

if [[ "${VEILNET:-false}" == "true" ]]; then
  mkdir -p "$OUT/agent-win-x64/agent"
  for platform in linux windows; do
    rid=linux-x64
    file=veil-dgram
    target="$OUT/agent-linux-x64"
    if [[ "$platform" == windows ]]; then
      rid=win-x64
      file=veil-dgram.exe
      target="$OUT/agent-win-x64/agent"
    fi
    CGO_ENABLED=0 GOOS="$platform" GOARCH=amd64 go build -C "$ROOT/tools/veil-dgram" \
      -mod=readonly -trimpath -o "$(cd "$target" && pwd)/$file" .
    cp "$target/$file" "$OUT/client-$rid/$file"
  done
  echo "Windows VeilNet requires a separate official wintun.dll next to each endpoint executable."
fi

echo
echo "Done. Bundles under $OUT:"
ls -1 "$OUT"
