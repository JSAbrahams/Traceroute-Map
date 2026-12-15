#!/usr/bin/env bash

. "$(dirname "$0")/util.sh"

min_words=5
if (( WORD_COUNT < min_words )); then
  log_warn "Subject line has fewer than $min_words words, consider being more descriptive: '$SUBJECT_LINE'"
fi
