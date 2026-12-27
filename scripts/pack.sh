#!/usr/bin/env bash
# Pack Veil.Server as a local NuGet package (mode A library).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROJECT="$ROOT/src/Veil.Server/Veil.Server.csproj"
OUT="${OUT:-$ROOT/artifacts/nuget}"
CONFIGURATION="${CONFIGURATION:-Release}"
VERSION="${VERSION:-}"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd -P)"

PACK_ARGS=(
  "$PROJECT"
  -c "$CONFIGURATION"
  -o "$OUT"
  --nologo
)

if [[ -n "$VERSION" ]]; then
  PACK_ARGS+=(-p:Version="$VERSION" -p:PackageVersion="$VERSION")
else
  VERSION="$(dotnet msbuild "$PROJECT" -nologo -getProperty:PackageVersion -p:Configuration="$CONFIGURATION")"
fi

echo "→ dotnet pack ${PACK_ARGS[*]}"
dotnet pack "${PACK_ARGS[@]}"

echo
echo "Packages:"
ls -la "$OUT"/Veil.Server*.nupkg

echo
echo "Run in the consuming project directory:"
printf '  dotnet add package Veil.Server --version %q --source %q\n' "$VERSION" "$OUT"
