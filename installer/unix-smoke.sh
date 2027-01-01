#!/bin/bash
set -euo pipefail
[ "$GITHUB_ACTIONS" = true ] && [ "$RUNNER_ENVIRONMENT" = github-hosted ] || exit 1
sdk_cache=$(npm config get cache)
node_dir=$(dirname "$(command -v node)")
if [[ "$RUNNER_OS" == macOS ]]; then
  app=/Library/AgentCredentialBridge
  launcher="$app/bin/bw-sm"
  export PATH="$app/bin:$PATH"
else
  app=/usr/lib/agent-credential-bridge
  launcher=/usr/bin/bw-sm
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
  [ "$(cat "$app/.bridge-native")" = "$2" ]
  hash -r
  [ "$(command -v bw-sm)" = "$launcher" ]
  [ ! -e "$app/node_modules" ]
  bw-sm call service_status | node -e "require('node:assert/strict').deepEqual(JSON.parse(require('fs').readFileSync(0)),{ok:true,value:{ok:true,service:'fake-sample-api',target_mode:'simulation'}})"
  sdk --install --offline
  (cd "$app" && node -e "if(typeof require('@bitwarden/sdk-napi').BitwardenClient!=='function')process.exit(1)")
  bw-sm presets | node -e "const r=JSON.parse(require('fs').readFileSync(0)); if (r.ok!==true||r.agent_secret_visible!==false||r.authorization_ready!==false||!r.presets?.length) process.exit(1);"
  node "$app/scripts/run-sm-wizard.mjs" --self-test | node -e "const r=JSON.parse(require('fs').readFileSync(0)); if(![r.ok,r.self_test,r.setup_complete,r.cleanup_complete,r.token_store_absent,r.helper_vault_free].every(x=>x===true)||r.authorization_ready!==false)process.exit(1);"
  sdk --remove
  [ ! -e "$app/node_modules" ]
  echo "bridge-native:checked:$2"
}
test_install "$1" 0.0.0
test_install "$2" "$3"
if [[ "$RUNNER_OS" == macOS ]]; then
  sudo "$app/uninstall"
else
  sudo dpkg --remove agent-credential-bridge
fi
hash -r
[ ! -e "$app" ] && [ ! -e "$launcher" ] && ! command -v bw-sm >/dev/null || exit 1
if [[ "$RUNNER_OS" == macOS ]]; then
  [ ! -e /private/etc/paths.d/agent-credential-bridge ]
fi
echo 'bridge-native:removed'
