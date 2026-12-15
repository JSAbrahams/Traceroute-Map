#!/usr/bin/env bash

# Lints the Python code and checks its formatting with ruff when Python, or what configures or pins ruff, is staged.
# It only checks, as `devbox run lint`; `devbox run format` fixes what ruff can.

. "$(dirname "$0")/util.sh"

set -euo pipefail

# Python lives in more than one directory, so this looks at the extension, not at a directory.
git diff --cached --name-only --diff-filter=ACMR -- '*.py' pyproject.toml devbox.json devbox.lock | grep -q . || exit 0
has devbox || exit 0

log_info "Linting the Python code and checking its formatting"
devbox run lint || {
  log_error "Run 'devbox run format' to fix what ruff can, stage the changes, and commit again."
  exit 1
}
