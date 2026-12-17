#!/usr/bin/env bash
exec "$(dirname "$0")/../scripts/ngrok.sh" reference-as "$@"
