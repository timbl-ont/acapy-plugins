compose_usage() {
  echo "Usage: $0 {reference-as|keycloak} [--engine ENGINE] <compose command> [options]" >&2
  exit 1
}

case "${1:-}" in
  reference-as|keycloak) variant=$1 ;;
  *) compose_usage ;;
esac
shift

engine=${DEMO_ENGINE:-}
if [[ -z "$engine" && -f "$(dirname "$0")/../$variant/.env" ]]; then
  engine=$(sed -n 's/^DEMO_ENGINE=//p' "$(dirname "$0")/../$variant/.env" \
    | tail -n 1 | tr -d "\"'")
fi
engine=${engine:-docker}
if [[ "${1:-}" == --engine ]]; then
  [[ -n "${2:-}" && "$2" != -* ]] || compose_usage
  engine=$2
  shift 2
fi

[[ $# -gt 0 ]] || compose_usage
compose=("$engine" compose)
compose_args=("$@")
cd "$(dirname "$0")/../$variant"
if ! command -v "${compose[0]}" >/dev/null 2>&1; then
  echo "Compose executable '${compose[0]}' not found." >&2
  exit 1
fi
