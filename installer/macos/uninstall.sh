#!/bin/bash
# Invoked by the operator as root. No glob or recursive deletion.
set -eu
[ "$(id -u)" = 0 ] || exit 1
id=org.agentcredentialbridge.cli
root=/Library/AgentCredentialBridge
[ -d "$root" ] && [ ! -L "$root" ] && [ ! -L /Library ] || exit 1
[ ! -e "$root/node_modules" ] || { echo "Remove the managed SDK first."; exit 1; }
entries=$(/usr/sbin/pkgutil --only-files --files "$id")
[ -n "$entries" ] || exit 1
# Refuse foreign receipt paths and replaced directories before unlinking.
while IFS= read -r entry; do
  case "$entry" in
    Library/AgentCredentialBridge/*|private/etc/paths.d/agent-credential-bridge) ;;
    *) exit 1 ;;
  esac
  case "/$entry/" in */../*|*/./*|*//*) exit 1 ;; esac
  parent=$(dirname "/$entry")
  [ "$(cd -P "$parent" && pwd -P)" = "$parent" ] || exit 1
  [ -f "/$entry" ] && [ ! -L "/$entry" ] || exit 1
done <<< "$entries"
while IFS= read -r entry; do
  /bin/rm "/$entry"
done <<< "$entries"
/usr/bin/find "$root" -depth -type d -empty -exec /bin/rmdir '{}' \;
[ ! -d "$root" ] || { echo 'Unrecognized files retained.'; exit 1; }
/usr/sbin/pkgutil --forget "$id"
