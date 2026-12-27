#!/usr/bin/env bash
# Runs a command, retrying only when its output shows a network failure, so a download outage
# heals while a real failure (a compile error, a bad podspec, a download whose hash differs) fails
# at once. The command's output is always shown. CMake's downloads report curl's own messages.
set -uo pipefail

log=$(mktemp)
trap 'rm -f "$log"' EXIT

network='Could not resolve host|Temporary failure in name resolution|UnknownHostException|Connection (reset|refused|timed out)|[Cc]onnect timed out|Read timed out|Operation timed out|SocketTimeoutException|SSLHandshakeException|SSL_ERROR|Received status code 5[0-9][0-9]|HTTP (error )?5[0-9][0-9]|curl: \((6|7|28|35|52|56)\)|Couldn.t (resolve host name|connect to server)|Timeout was reached'

for attempt in 1 2 3; do
  "$@" 2>&1 | tee "$log"
  status=${PIPESTATUS[0]}
  if [ "$status" -eq 0 ]; then
    exit 0
  fi
  if ! grep -qE "$network" "$log"; then
    exit "$status"
  fi
  [ "$attempt" -lt 3 ] || break
  echo "$1 hit a network error (attempt $attempt); retrying in $((attempt * 30)) s" >&2
  sleep $((attempt * 30))
done
exit "$status"
