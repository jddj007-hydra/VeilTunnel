#!/usr/bin/env bash
# Local-only smoke test. The demo handles both the WebSocket and the HTTP target.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
for cmd in dotnet curl openssl ss env; do
  command -v "$cmd" >/dev/null || { echo "Missing command: $cmd" >&2; exit 1; }
done

listeners=$(ss -Hlt '( sport = :5080 or sport = :19022 )')
if [[ -n $listeners ]]; then
  echo 'Ports 5080 and 19022 must be free. Leave existing services running and use another test host.' >&2
  exit 1
fi
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
server=
client=
cleanup() {
  for pid in "$client" "$server"; do
    if [[ -n $pid ]]; then
      kill -TERM "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Do not read local veil.json or use a running daemon.
dotnet publish samples/Veil.Demo -c Release -o "$work/demo" --nologo
dotnet publish src/Veil.Client -c Release -o "$work/client" --nologo
cat >"$work/test.json" <<'JSON'
{"nodes":{"smoke":{"server":"ws://127.0.0.1:5080/api/v1/stream",
"token":"${VEIL_LOCAL_TOKEN}","local":"127.0.0.1:19022","remote":"127.0.0.1:5080","reconnect":false}}}
JSON
secret=$(openssl rand -hex 32)

# Start with an empty content root and environment. The Demo appsettings and any
# user-supplied Veil/Kestrel overrides must not add targets or public listeners.
# Read the temporary token from stdin so it never appears in a command argument.
run_local() {
  cd "$work"
  exec env -i PATH="$PATH" HOME="$work" XDG_STATE_HOME="$work" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    bash -euc '
      IFS= read -r value
      export "$1=$value"
      shift
      exec dotnet "$@"
    ' smoke "$@" <<< "$secret"
}
run_local Veil__Token demo/Veil.Demo.dll --urls http://127.0.0.1:5080 \
  --Veil:AllowedTargets:0=127.0.0.1:5080 >"$work/demo.log" 2>&1 &
server=$!

health() {
  local pid=$1 port=$2
  for ((i=0;i<60;i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    if [[ $(curl -qfs --noproxy '*' --connect-timeout 1 --max-time 2 "http://127.0.0.1:$port/health") == '{"status":"healthy"}' ]]; then
      return 0
    fi
    sleep 0.15
  done
  echo "Health check failed on port $port. Check the port, dotnet --list-runtimes and the build output." >&2
  return 1
}
health "$server" 5080
run_local VEIL_LOCAL_TOKEN client/veil.dll --config "$work/test.json" smoke >"$work/client.log" 2>&1 &
client=$!
unset secret
health "$client" 19022
if ! kill -0 "$server" 2>/dev/null || ! kill -0 "$client" 2>/dev/null || ! grep -Fq 'tunnel established' "$work/client.log"; then
  echo 'Tunnel was not confirmed. Verify that both 5080 and 19022 are free.' >&2
  exit 1
fi
echo 'PASS 127.0.0.1:19022 -> Veil.Demo -> 127.0.0.1:5080/health'
