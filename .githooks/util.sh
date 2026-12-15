#!/usr/bin/env bash

. "$(dirname "${BASH_SOURCE[0]}")/../scripts/util/log.sh"

# Succeeds if a staged file falls under one of the given paths.
# Symlinks under those paths count too: a change to the file or directory a symlink points to also succeeds.
staged_in() {
  local root entry link target paths=("$@")
  root="$(git rev-parse --show-toplevel)"

  # Symlinks are stored in the index with mode 120000, and their content is the target.
  while IFS= read -r -d '' entry; do
    [[ "$entry" == 120000\ * ]] || continue
    link="${entry#*$'\t'}"
    target="$(git cat-file -p ":$link")"
    target="$(realpath -m --relative-to="$root" "$root/$(dirname "$link")/$target")"
    # A target outside the repository cannot be staged.
    [[ "$target" == ../* || "$target" == /* ]] && continue
    paths+=("$target")
  done < <(git ls-files --stage -z -- "$@")

  git --literal-pathspecs diff --cached --name-only --diff-filter=ACMR -- "${paths[@]}" | grep -q .
}

# Succeeds if the given command is on PATH, and otherwise reports that a check is skipped.
has() {
  command -v "$1" > /dev/null && return 0
  log_warn "'$1' not found, skipping this check"
  return 1
}
