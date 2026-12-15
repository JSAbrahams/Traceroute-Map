#!/usr/bin/env bash

. "$(dirname "$0")/util.sh"

if [ -z "$SUBJECT_LINE" ]; then
  log_error "Commit message cannot be empty"
  print_help_msg
  exit 1
fi

if [[ "$SUBJECT_LINE" != *": "* ]]; then
  log_error "Commit message has an invalid format: '$SUBJECT_LINE'"
  print_help_msg
  exit 1
fi

type="${SUBJECT_LINE%%:*}"
if ! grep -qx "$type" <(tr ' ' '\n' <<< "$VALID_TYPES"); then
  log_error "Commit message has an invalid type: '$type'"
  print_help_msg
  exit 1
fi

summary="${SUBJECT_LINE#*: }"
if [[ -z "$summary" ]]; then
  log_error "Commit message is missing a summary after '$type: '"
  print_help_msg
  exit 1
fi

if (( ${#SUBJECT_LINE} > 50 )); then
  log_error "Subject line is ${#SUBJECT_LINE} characters, at most 50 are allowed."
  log_error "Subject line, with the excess shown in red:"
  log_error -n && printf "%s%b\n" "${SUBJECT_LINE:0:50}" "${ANSI_RED}${SUBJECT_LINE:50}${ANSI_NC}"
  print_help_msg
  exit 1
fi

if [[ "$SUBJECT_LINE" == *. ]]; then
  log_error "Subject line should not end with a period: '$SUBJECT_LINE'"
  print_help_msg
  exit 1
fi

if (( LINE_COUNT > 1 )) && [ -n "$SECOND_LINE" ]; then
  log_error "Missing blank line between subject and body: '$SECOND_LINE'"
  print_help_msg
  exit 1
fi

too_long=false
line_no=1
while IFS= read -r line; do
  line_no=$((line_no + 1))
  if (( ${#line} > 72 )); then
    log_error "Body line $line_no is ${#line} characters, at most 72 are allowed:"
    log_error -n && printf "%s%b\n" "${line:0:72}" "${ANSI_RED}${line:72}${ANSI_NC}"
    too_long=true
  fi
done <<< "$BODY"

if [ "$too_long" = true ]; then
  print_help_msg
  exit 1
fi
