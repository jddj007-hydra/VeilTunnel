#!/usr/bin/env bash
# Pack Veil.Server as a local NuGet package (mode A library).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/artifacts/nuget}"
CONFIGURATION="${CONFIGURATION:-Release}"
VERSION="${VERSION:-}"

mkdir -p "$OUT"

PACK_ARGS=(
  "$ROOT/src/Veil.Server/Veil.Server.csproj"
  -c "$CONFIGURATION"
  -o "$OUT"
  --nologo
)

if [[ -n "$VERSION" ]]; then
  PACK_ARGS+=(-p:Version="$VERSION" -p:PackageVersion="$VERSION")
fi

echo "→ dotnet pack ${PACK_ARGS[*]}"
dotnet pack "${PACK_ARGS[@]}"

echo
echo "Packages:"
ls -la "$OUT"/Veil.Server*.nupkg

echo
echo "Add a local source (once):"
echo "  dotnet nuget add source \"$OUT\" --name veil-local"
echo "Consume:"
echo "  dotnet add package Veil.Server --source \"$OUT\" --prerelease"
echo "  # or: --version <x.y.z> after pack with VERSION=x.y.z"
