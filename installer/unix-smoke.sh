#!/bin/bash
set -euo pipefail
[ "$GITHUB_ACTIONS" = true ] && [ "$RUNNER_ENVIRONMENT" = github-hosted ] || exit 1
sdk_cache=$(npm config get cache)
node_dir=$(dirname "$(command -v node)")
if [[ "$RUNNER_OS" == macOS ]]; then
  app=/Library/AgentCredentialBridge
  export PATH="$app/bin:$PATH"
else
  app=/usr/lib/agent-credential-bridge
fi
[ ! -e "$app" ] || exit 1
cd "$(mktemp -d)"
sdk() {
  sudo env "PATH=$node_dir:/usr/bin:/bin:/usr/sbin:/sbin" "npm_config_cache=$sdk_cache" node "$app/scripts/installed-sdk.mjs" "$@"
}
test_install() {
  if [[ "$RUNNER_OS" == macOS ]]; then
    sudo /usr/sbin/installer -pkg "$1" -target /
  else
    sudo dpkg --install "$1"
  fi
  [ "$(node -p "require('$app/package.json').version")" = "$2" ]
  sdk --install --offline
  bw-sm presets | node -e "const r=JSON.parse(require('fs').readFileSync(0)); if (!r.ok||r.agent_secret_visible!==false) process.exit(1);"
  node "$app/scripts/run-sm-wizard.mjs" --self-test | node -e "const r=JSON.parse(require('fs').readFileSync(0)); if(!r.setup_complete||!r.cleanup_complete)process.exit(1);"
  sdk --remove
}
test_install "$1" 0.0.0
test_install "$2" "$3"
if [[ "$RUNNER_OS" == macOS ]]; then
  sudo "$app/uninstall"
else
  sudo dpkg --remove agent-credential-bridge
fi
hash -r
[ ! -e "$app" ] && ! command -v bw-sm >/dev/null || exit 1
