#!/usr/bin/env bash
# Exercise release decisions against a local gh stand-in. No GitHub credentials are used.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/scripts" "$work/tools" "$work/binaries/fixture/release"
cp scripts/release.sh "$work/scripts/"
cd "$work"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init --quiet
touch README.md
git add scripts/release.sh README.md
git -c user.name=test -c user.email=test@example.invalid commit --quiet -m fixture
export VERSION=1.2.3 TARGET=fixture CARGO_TARGET_DIR="$work/binaries" CARGO=/bin/false
export SKIP_BUILD=1 SKIP_CI=1 ALLOW_DIRTY=1 DIST_DIR="$work/dist" DRY_RUN=0
for bin in hc-client hc-server; do
  printf '#!/bin/sh\necho "%s 1.2.3"\n' "$bin" > "$CARGO_TARGET_DIR/$TARGET/release/$bin"
  chmod +x "$CARGO_TARGET_DIR/$TARGET/release/$bin"
done

cat > tools/gh <<'MOCK'
#!/usr/bin/env bash
set -eu
case "$1 $2" in
  'auth status') ;;
  'release view')
    case "$STATE" in
      missing) echo 'release not found' >&2; exit 1 ;;
      draft) echo main ;;
      published) ;;
    esac ;;
  'api repos/{owner}/{repo}/git/matching-refs/tags/v1.2.3')
    echo refs/tags/v1.2.3-rc.10
    if [[ "$HAS_TAG" == yes ]]; then echo refs/tags/v1.2.3; fi ;;
  'api repos/{owner}/{repo}/commits/refs/tags/v1.2.3'|'api repos/{owner}/{repo}/commits/main')
    echo "$REMOTE_COMMIT" ;;
  'release upload'|'release create') echo "$2" > mutation ;;
  *) echo "Unexpected gh invocation: $*" >&2; exit 1 ;;
esac
MOCK
chmod +x tools/gh
export PATH="$work/tools:$PATH" STATE=draft HAS_TAG=no REMOTE_COMMIT=another-commit
expect_refusal() {
  if scripts/release.sh release > result.log 2>&1; then
    echo "Unexpected success for $STATE with target $REMOTE_COMMIT" >&2
    exit 1
  fi
  grep -Fq "$1" result.log
  [[ ! -f mutation ]]
}

expect_refusal 'draft v1.2.3 targets another-commit'
REMOTE_COMMIT=$(git rev-parse HEAD)
scripts/release.sh release > result.log
[[ $(<mutation) == upload ]]
rm mutation

STATE=published HAS_TAG=yes
expect_refusal 'only drafts can be updated locally'
REMOTE_COMMIT=another-commit
expect_refusal 'remote v1.2.3 points to another-commit'
STATE=missing HAS_TAG=no
scripts/release.sh release > result.log
[[ $(<mutation) == create ]]
