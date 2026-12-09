#!/usr/bin/env bash
# Exercise local tag resolution without changing tags in the project checkout.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/scripts"
cp scripts/release.sh "$work/scripts/"
cd "$work"
unset VERSION
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init --quiet
git config user.email release-test@example.invalid
git config user.name release-test
git add scripts/release.sh
git commit --quiet -m fixture

[[ $(scripts/release.sh version) == "0.0.0-dev+g$(git rev-parse --short HEAD)" ]]
git tag -a v1.2.3-rc.1 -m rc
[[ $(scripts/release.sh version) == 1.2.3-rc.1 ]]
git tag v1.2.3
if scripts/release.sh version >/dev/null 2>&1; then
  echo 'Expected ambiguous release tags to require VERSION' >&2
  exit 1
fi
[[ $(VERSION=v1.2.3 scripts/release.sh version) == 1.2.3 ]]
[[ $(VERSION=1.2.3+build.01 scripts/release.sh version) == 1.2.3+build.01 ]]

git commit --allow-empty --quiet -m untagged
[[ $(scripts/release.sh version) == "0.0.0-dev+g$(git rev-parse --short HEAD)" ]]
for invalid in 1.2 01.2.3 1.2.3-rc.01 1.2.3+bad_meta; do
  if VERSION="$invalid" scripts/release.sh version >/dev/null 2>&1; then
    echo "Expected invalid release version to be rejected: $invalid" >&2
    exit 1
  fi
done
