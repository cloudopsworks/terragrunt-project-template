#!/usr/bin/env bash
##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
set -euo pipefail

# Replay a template upgrade offline. Both fixture repos and their commits are disposable.
: "${1:?usage: bash tests/upgrade.sh <previous-tag> [candidate-tree-ish]}"
repo=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fixture() {
  local dest=$1 ref=$2
  git init -q -b master "$dest"
  git -C "$repo" archive "$ref" | tar -x -C "$dest"
  git -C "$dest" add .
  git -C "$dest" -c user.name=Fixture -c user.email=fixture@example.invalid \
    -c commit.gpgsign=false commit -qm 'test: prepare upgrade fixture'
}

# Isolate native Git and system Git from the operator's config and credentials.
export HOME="$tmp/home" XDG_CONFIG_HOME="$tmp/config" GIT_CONFIG_NOSYSTEM=1
mkdir -p "$HOME" "$XDG_CONFIG_HOME"
fixture "$tmp/consumer" "$1"
fixture "$tmp/source" "${2:-HEAD}"
git -C "$tmp/consumer" remote add origin https://github.com/example/upgrade-fixture.git
git config --global "url.file://$tmp/source.insteadOf" https://github.com/cloudopsworks/terragrunt-project-template.git
export GIT_ALLOW_PROTOCOL=file GIT_TERMINAL_PROMPT=0
# Native Git can fall back to system Git; neither may fetch over the network.
export HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 NO_PROXY=
export https_proxy="$HTTPS_PROXY" http_proxy="$HTTP_PROXY" no_proxy=''

# Use Tronador's actual file selection. Stub only the gh repo set-default operation.
tronador repos upgrade master --workdir "$tmp/consumer" --gh /usr/bin/true --no-commit
for path in .cloudopsworks/_VERSION .github/workflows/{plan,deploy}.yml \
  .cloudopsworks/hooks/terragrunt-{dispatch,plan-summary,pr-plan}.cjs; do
  cmp "$tmp/source/$path" "$tmp/consumer/$path"
  git -C "$tmp/consumer" ls-files --error-unmatch -- "$path" >/dev/null
done
echo 'Upgrade installed the version marker, both workflows and all three managed helpers.'
