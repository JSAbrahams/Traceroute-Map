#!/usr/bin/env bash

. "$(dirname "$0")/util.sh"

set -euo pipefail

has devbox || exit 0

devbox run branch-name || {
  log_error "Invalid branch name '$(git rev-parse --abbrev-ref HEAD)'. Only letters, digits, '/' and '-' are allowed."
  exit 1
}
