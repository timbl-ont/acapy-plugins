#!/usr/bin/env bash
# ngrok launcher for the demo: passes one public ngrok URL to every container.
#
# "up" finds the URL once, then exports it as PUBLIC_URL for docker-compose.yaml:
#   - PUBLIC_URL already set in the environment or in .env (a fixed ngrok domain): used as is.
#   - otherwise: starts ngrok first and reads the URL of its "issuer" tunnel.
# Every other command is passed to compose unchanged.
#
set -euo pipefail

source "$(dirname "$0")/compose.sh" "$@"
set -- "${compose_args[@]}"
export COMPOSE_PROFILES=
compose+=(--profile ngrok)

NGROK_API=${NGROK_API:-http://localhost:4040}
WAIT_ATTEMPTS=${WAIT_ATTEMPTS:-30}
WAIT_INTERVAL=${WAIT_INTERVAL:-1}

# Only "up" needs the real URL, but the compose file requires PUBLIC_URL for every command.
if [[ "${1:-}" != "up" ]]; then
  export PUBLIC_URL=${PUBLIC_URL:-unused}
  export ISSUER_URL=${ISSUER_URL:-$PUBLIC_URL}
  export APP_URL=${APP_URL:-$PUBLIC_URL}
  export AUTH_URL=${AUTH_URL:-$PUBLIC_URL}
  exec "${compose[@]}" "$@"
fi
shift

if [[ -z "${PUBLIC_URL:-}" && -f .env ]]; then
  PUBLIC_URL=$(sed -n 's/^PUBLIC_URL=//p' .env | tail -n 1 | tr -d "\"'")
fi

if [[ -z "${PUBLIC_URL:-}" ]]; then
  for tool in curl jq; do
    command -v "$tool" >/dev/null 2>&1 || { echo "$tool is required to look up the ngrok URL" >&2; exit 1; }
  done

  # ngrok has no PUBLIC_URL of its own, so it can start before the URL is known.
  PUBLIC_URL=placeholder ISSUER_URL=placeholder APP_URL=placeholder AUTH_URL=placeholder \
    "${compose[@]}" up -d ngrok

  echo "Waiting for the 'issuer' ngrok tunnel..." >&2
  for attempt in $(seq 1 "$WAIT_ATTEMPTS"); do
    PUBLIC_URL=$(curl --silent --fail --max-time 2 "${NGROK_API}/api/tunnels" \
      | jq -r '.tunnels[]? | select(.name == "issuer") | .public_url // empty' 2>/dev/null || true)
    [[ -n "$PUBLIC_URL" ]] && break
    sleep "$WAIT_INTERVAL"
  done
  if [[ -z "$PUBLIC_URL" ]]; then
    echo "No 'issuer' tunnel at ${NGROK_API}/api/tunnels. Check NGROK_AUTHTOKEN and: ${compose[*]} logs ngrok" >&2
    PUBLIC_URL=placeholder ISSUER_URL=placeholder APP_URL=placeholder AUTH_URL=placeholder \
      "${compose[@]}" stop ngrok
    exit 1
  fi
fi

export PUBLIC_URL=${PUBLIC_URL%/}
export ISSUER_URL=$PUBLIC_URL
export APP_URL=$PUBLIC_URL
export AUTH_URL=$PUBLIC_URL
echo "PUBLIC_URL: $PUBLIC_URL"

exec "${compose[@]}" up "$@"
