#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/compose.sh" "$@"
set -- "${compose_args[@]}"
export COMPOSE_PROFILES=

ZROK_WAIT_ATTEMPTS=${ZROK_WAIT_ATTEMPTS:-30}
ZROK_WAIT_INTERVAL=${ZROK_WAIT_INTERVAL:-1}
ZROK_STATE_DIR="$PWD/.zrok-state"

read_env_value() {
  local key=$1
  [[ -f .env ]] || return 0
  sed -n "s/^${key}=//p" .env | tail -n 1 | tr -d "\"'"
}

ZROK_ISSUER_NAME=${ZROK_ISSUER_NAME:-$(read_env_value ZROK_ISSUER_NAME)}
ZROK_APP_NAME=${ZROK_APP_NAME:-$(read_env_value ZROK_APP_NAME)}
ZROK_AUTH_NAME=${ZROK_AUTH_NAME:-$(read_env_value ZROK_AUTH_NAME)}

zrok_target() {
  case "$1" in
    issuer) printf '%s' 'http://localhost:8082' ;;
    app) printf '%s' 'http://localhost:3002' ;;
    auth)
      if [[ "$variant" == keycloak ]]; then
        printf '%s' 'http://localhost:8180'
      else
        printf '%s' 'http://localhost:9001'
      fi
      ;;
  esac
}

zrok_share_name() {
  case "$1" in
    issuer) printf '%s' "$ZROK_ISSUER_NAME" ;;
    app) printf '%s' "$ZROK_APP_NAME" ;;
    auth) printf '%s' "$ZROK_AUTH_NAME" ;;
  esac
}

zrok_file() {
  printf '%s/%s.%s' "$ZROK_STATE_DIR" "$1" "$2"
}

stop_zrok_shares() {
  local name target pid_file pid process_command failed=0
  for name in issuer app auth; do
    pid_file=$(zrok_file "$name" pid)
    if [[ ! -f "$pid_file" ]]; then
      continue
    fi
    pid=$(<"$pid_file")
    target=$(zrok_target "$name")
    if [[ ! "$pid" =~ ^[0-9]+$ ]]; then
      echo "Invalid zrok PID in $pid_file; leaving it for inspection." >&2
      failed=1
      continue
    fi
    if kill -0 "$pid" 2>/dev/null; then
      process_command=$(ps -p "$pid" -o command= 2>/dev/null || true)
      case "$process_command" in
        *"zrok share public $target"*) ;;
        *)
          echo "PID $pid is no longer the zrok share for $target; not stopping it." >&2
          failed=1
          continue
          ;;
      esac
      if ! kill -TERM "$pid"; then
        echo "Could not stop zrok share process $pid ($target)." >&2
        failed=1
        continue
      fi
      for _ in $(seq 1 10); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
      done
      if kill -0 "$pid" 2>/dev/null; then
        process_command=$(ps -p "$pid" -o command= 2>/dev/null || true)
        case "$process_command" in
          *"zrok share public $target"*)
            if ! kill -KILL "$pid"; then
              echo "Could not force-stop zrok share process $pid ($target)." >&2
              failed=1
              continue
            fi
            ;;
          *) echo "PID $pid changed while stopping; not sending another signal." >&2 ;;
        esac
      fi
    fi
    rm -f "$pid_file" "$(zrok_file "$name" url)" "$(zrok_file "$name" log)"
  done
  rmdir "$ZROK_STATE_DIR" 2>/dev/null || true
  return "$failed"
}

start_zrok_shares() {
  local name target pid host all_ready attempt share_name
  if [[ ! "$ZROK_WAIT_ATTEMPTS" =~ ^[1-9][0-9]*$ || ! "$ZROK_WAIT_INTERVAL" =~ ^[1-9][0-9]*$ ]]; then
    echo "ZROK_WAIT_ATTEMPTS and ZROK_WAIT_INTERVAL must be positive integers." >&2
    return 1
  fi
  command -v zrok >/dev/null 2>&1 || {
    echo "zrok is required; install and enroll the zrok CLI before starting this demo." >&2
    return 1
  }
  if [[ -d "$ZROK_STATE_DIR" ]] && ! stop_zrok_shares; then
    echo "Could not clean up existing zrok shares; run ./zrok.sh down and inspect $ZROK_STATE_DIR." >&2
    return 1
  fi
  mkdir -p "$ZROK_STATE_DIR"
  echo "Starting zrok shares; waiting for public URLs before running Compose..." >&2
  for name in issuer app auth; do
    target=$(zrok_target "$name")
    share_name=$(zrok_share_name "$name")
    : > "$(zrok_file "$name" log)"
    if [[ -n "$share_name" ]]; then
      nohup zrok share public "$target" --headless -n "public:$share_name" \
        > "$(zrok_file "$name" log)" 2>&1 < /dev/null &
    else
      nohup zrok share public "$target" --headless \
        > "$(zrok_file "$name" log)" 2>&1 < /dev/null &
    fi
    pid=$!
    printf '%s\n' "$pid" > "$(zrok_file "$name" pid)"
  done

  for attempt in $(seq 1 "$ZROK_WAIT_ATTEMPTS"); do
    all_ready=1
    for name in issuer app auth; do
      pid=$(<"$(zrok_file "$name" pid)")
      if ! kill -0 "$pid" 2>/dev/null; then
        echo "The zrok share for $(zrok_target "$name") exited before publishing its URL:" >&2
        cat "$(zrok_file "$name" log)" >&2
        stop_zrok_shares || echo "One or more zrok share processes could not be stopped." >&2
        return 1
      fi
      host=$(grep -Eo '[[:alnum:]][[:alnum:].-]*\.shares?\.zrok\.io' \
        "$(zrok_file "$name" log)" | head -n 1 || true)
      if [[ -n "$host" ]]; then
        printf 'https://%s\n' "$host" > "$(zrok_file "$name" url)"
      else
        all_ready=0
      fi
    done
    [[ "$all_ready" -eq 1 ]] && break
    [[ "$attempt" -eq "$ZROK_WAIT_ATTEMPTS" ]] && break
    sleep "$ZROK_WAIT_INTERVAL"
  done

  for name in issuer app auth; do
    if [[ ! -s "$(zrok_file "$name" url)" ]]; then
      echo "Timed out waiting for the zrok share for $(zrok_target "$name"). Log:" >&2
      cat "$(zrok_file "$name" log)" >&2
      stop_zrok_shares || echo "One or more zrok share processes could not be stopped." >&2
      return 1
    fi
  done

  export ISSUER_URL=$(<"$(zrok_file issuer url)")
  export APP_URL=$(<"$(zrok_file app url)")
  export AUTH_URL=$(<"$(zrok_file auth url)")
  if [[ "$ISSUER_URL" == "$APP_URL" || "$ISSUER_URL" == "$AUTH_URL" || "$APP_URL" == "$AUTH_URL" ]]; then
    echo "zrok returned duplicate URLs; refusing to start with three public services on one hostname." >&2
    stop_zrok_shares || echo "One or more zrok share processes could not be stopped." >&2
    return 1
  fi
  export PUBLIC_URL=unused
  echo "ISSUER_URL: $ISSUER_URL"
  echo "APP_URL: $APP_URL"
  echo "AUTH_URL: $AUTH_URL"
}

on_signal() {
  local exit_code
  case "$1" in
    INT) exit_code=130 ;;
    TERM) exit_code=143 ;;
    HUP) exit_code=129 ;;
  esac
  trap - INT TERM HUP
  stop_zrok_shares || echo "One or more zrok share processes could not be stopped." >&2
  exit "$exit_code"
}

if [[ "$1" != up ]]; then
  if [[ "$1" == down ]]; then
    stop_status=0
    stop_zrok_shares || stop_status=$?
  else
    stop_status=0
  fi
  export PUBLIC_URL=unused
  export ISSUER_URL=${ISSUER_URL:-unused}
  export APP_URL=${APP_URL:-unused}
  export AUTH_URL=${AUTH_URL:-unused}
  if "${compose[@]}" "$@"; then
    compose_status=0
  else
    compose_status=$?
  fi
  if [[ "$stop_status" -ne 0 ]]; then
    exit "$stop_status"
  fi
  exit "$compose_status"
fi

shift
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM
trap 'on_signal HUP' HUP
start_zrok_shares
detached=0
for arg in "$@"; do
  case "$arg" in
    -d|--detach) detached=1 ;;
  esac
done
if "${compose[@]}" up "$@"; then
  compose_status=0
else
  compose_status=$?
fi
if [[ "$detached" -eq 1 && "$compose_status" -eq 0 ]]; then
  trap - INT TERM HUP
  exit 0
fi
stop_zrok_shares || echo "One or more zrok share processes could not be stopped." >&2
trap - INT TERM HUP
exit "$compose_status"
