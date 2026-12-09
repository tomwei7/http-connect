#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CARGO="${CARGO:-cargo}"
CARGO_FLAGS="${CARGO_FLAGS:-}"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}"
DIST_DIR="${DIST_DIR:-dist}"
TARGET="${TARGET:-}"
DRY_RUN="${DRY_RUN:-0}"
SKIP_CI="${SKIP_CI:-0}"
SKIP_BUILD="${SKIP_BUILD:-0}"
ALLOW_DIRTY="${ALLOW_DIRTY:-0}"
BINS=(hc-client hc-server)
STAGE_PARENT=""

cleanup() {
  if [[ -n "${STAGE_PARENT:-}" && -d "$STAGE_PARENT" ]]; then
    rm -rf "$STAGE_PARENT"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: scripts/release.sh <command>

Commands:
  version   Print the version used for local builds and packages
  release-version  Validate and print the version for a tagged release and its OCI images
  package   Build versioned binaries and create .tar.gz + .sha256 in DIST_DIR
  tag       Recommended CI release flow: run CI checks, verify clean git tree and version,
            create annotated v<version> tag, and push it to trigger GitHub Actions
            multi-arch musl builds and GitHub Release publishing
  release   Local draft release flow: run CI checks, build & package locally, and create a
            DRAFT GitHub Release (or update assets in an existing draft) via gh CLI
            without pushing a git tag (so it does not race with .github/workflows/release.yml)

Environment variables:
  VERSION       SemVer (optional 'v' prefix); otherwise use the unique release tag at HEAD
  TARGET        Rust target triple (defaults to host triple from `rustc -vV`)
  DIST_DIR      Output directory for archives (default: dist)
  CARGO         Cargo executable (default: cargo)
  CARGO_FLAGS   Extra flags passed to cargo build
  DRY_RUN=1     Print git/gh mutation commands instead of executing them
  SKIP_CI=1     Skip `make ci` before tagging/releasing
  SKIP_BUILD=1  Reuse binaries if both report the requested version, otherwise build
  ALLOW_DIRTY=1 Allow tagging/releasing with uncommitted changes (not recommended)
EOF
}

die() {
  echo "error: $*" >&2
  exit 1
}

is_semver() {
  local LC_ALL=C
  local number='(0|[1-9][0-9]*)' metadata='[0-9A-Za-z-]+'
  # Numeric prerelease identifiers cannot have leading zeroes.
  local pre="($number|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
  local pattern="^${number}\.${number}\.${number}(-${pre}(\.${pre})*)?(\+${metadata}(\.${metadata})*)?$"
  [[ "$1" =~ $pattern ]]
}

resolve_version() {
  local mode=${1:-package} ver tag tags head dev_version="0.0.0-dev"
  if [[ -n ${VERSION:-} ]]; then
    ver=${VERSION#v}
    is_semver "$ver" || die "invalid semantic version: '$VERSION'"
  else
    ver=""
    if head=$(git rev-parse --short HEAD 2>/dev/null); then
      dev_version+="+g$head"
      tags=$(git tag --points-at "$head" --list 'v[0-9]*') || return 1
      while IFS= read -r tag; do
        is_semver "${tag#v}" || continue
        [[ -z "$ver" ]] || die "multiple release tags at HEAD; select one with VERSION"
        ver=${tag#v}
      done <<< "$tags"
    fi
    if [[ -z "$ver" ]]; then
      [[ "$mode" == package ]] || die "set VERSION for a new release or check out a release tag"
      ver=$dev_version
    fi
  fi
  # Replacing '+' with '_' in the OCI tag preserves the ASCII version length.
  if [[ "$mode" == release && ${#ver} -gt 128 ]]; then
    die "release version exceeds the 128-character OCI tag limit"
  fi
  printf '%s\n' "$ver"
}

resolve_target() {
  if [[ -n "$TARGET" ]]; then
    echo "$TARGET"
  else
    rustc -vV | awk '/^host:/ && !found { print $2; found=1 }'
  fi
}

check_clean_worktree() {
  if [[ "$ALLOW_DIRTY" == "1" ]]; then
    return 0
  fi
  if [[ -n "$(git status --porcelain)" ]]; then
    die "git working tree is dirty; commit or stash changes first (or set ALLOW_DIRTY=1)"
  fi
}

run_ci_if_enabled() {
  if [[ "$SKIP_CI" == "1" ]]; then
    echo "==> Skipping CI checks (SKIP_CI=1)"
    return 0
  fi
  echo "==> Running local CI checks (${MAKE:-make} ci)"
  "${MAKE:-make}" ci CARGO="$CARGO" CARGO_FLAGS="$CARGO_FLAGS" CARGO_TARGET_DIR="$CARGO_TARGET_DIR"
}

# Check the staged copies so that the files we verify are the ones we archive.
stage_matching_binaries() {
  local bin_dir=$1 stage_dir=$2 version=$3 bin actual
  for bin in "${BINS[@]}"; do
    [[ -x "$bin_dir/$bin" ]] || return 1
    install -m 755 "$bin_dir/$bin" "$stage_dir/$bin" || return 1
    actual=$("$stage_dir/$bin" --version 2>/dev/null) || return 1
    [[ "$actual" == "$bin $version" ]] || return 1
  done
}

cmd_package() {
  local ver target_triple archive_base stage_dir archive_path sha_path
  ver="$1"
  target_triple="$(resolve_target)"
  [[ -n "$target_triple" ]] || die "failed to determine Rust target triple"

  local bin_subdir="${TARGET:+$TARGET/}release"
  local package_target_dir="$CARGO_TARGET_DIR/hc-package"
  local package_bin_dir="$package_target_dir/$bin_subdir"

  archive_base="http-connect-v${ver}-${target_triple}"
  STAGE_PARENT="$(mktemp -d)"
  stage_dir="${STAGE_PARENT}/${archive_base}"
  mkdir -p "$package_bin_dir" "$stage_dir/examples" "$DIST_DIR"
  # Ordinary Cargo builds use a separate target directory. Serialize packagers
  # until their binaries and archive checksums have been staged.
  local lock_fd bin
  exec {lock_fd}>"$package_bin_dir/.hc-package.lock"
  flock "$lock_fd"
  if [[ "$SKIP_BUILD" == "1" ]] && {
    stage_matching_binaries "$CARGO_TARGET_DIR/$bin_subdir" "$stage_dir" "$ver" ||
      stage_matching_binaries "$package_bin_dir" "$stage_dir" "$ver"
  }; then
    echo "==> Reusing binaries reporting $ver"
  else
    local -a cmd=("$CARGO" build --release --bins --target-dir "$package_target_dir")
    if [[ -n "$TARGET" ]]; then
      cmd+=(--target "$TARGET")
    fi
    if [[ -n "$CARGO_FLAGS" ]]; then
      local -a extra_flags=()
      read -r -a extra_flags <<< "$CARGO_FLAGS"
      cmd+=("${extra_flags[@]}")
    fi
    echo "==> Building release binaries: ${cmd[*]}"
    HC_VERSION="$ver" "${cmd[@]}"
    for bin in "${BINS[@]}"; do
      install -m 755 "$package_bin_dir/$bin" "$stage_dir/$bin"
    done
  fi
  install -m 644 README.md "${stage_dir}/README.md"
  for f in examples/client.toml examples/server.toml examples/upstreams.toml; do
    if [[ -f "$f" ]]; then
      install -m 644 "$f" "${stage_dir}/${f}"
    fi
  done
  if [[ -f examples/linux-routing.sh ]]; then
    install -m 755 examples/linux-routing.sh "${stage_dir}/examples/linux-routing.sh"
  fi

  archive_path="${DIST_DIR}/${archive_base}.tar.gz"
  sha_path="${archive_path}.sha256"

  tar --owner=0 --group=0 --numeric-owner -C "$STAGE_PARENT" -czf "$archive_path" "$archive_base"
  rm -rf "$STAGE_PARENT"
  STAGE_PARENT=""
  (
    cd "$DIST_DIR"
    sha256sum "$(basename "$archive_path")" > "$(basename "$sha_path")"
  )

  exec {lock_fd}>&-

  echo "==> Created archive: ${archive_path}"
  cat "$sha_path"
}

create_and_push_tag() {
  local tag="$1"
  local tag_ref="refs/tags/${tag}"
  if git rev-parse -q --verify "$tag_ref" >/dev/null; then
    local tag_commit head_commit
    tag_commit="$(git rev-list -n 1 "$tag_ref")"
    head_commit="$(git rev-parse HEAD)"
    if [[ "$tag_commit" != "$head_commit" ]]; then
      die "tag '${tag}' already exists and points to ${tag_commit}, not HEAD (${head_commit})"
    fi
    echo "==> Tag '${tag}' already exists on HEAD"
  else
    if [[ "$DRY_RUN" == "1" ]]; then
      echo "[dry-run] git tag -a ${tag} -m 'Release ${tag}'"
    else
      echo "==> Creating annotated tag ${tag}"
      git tag -a "$tag" -m "Release ${tag}"
    fi
  fi

  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] git push origin ${tag_ref}"
  else
    echo "==> Pushing tag ${tag} to origin"
    git push origin "$tag_ref"
  fi
}

cmd_tag() {
  local ver tag
  ver="$(resolve_version release)"
  tag="v${ver}"

  check_clean_worktree
  HC_VERSION="$ver" run_ci_if_enabled
  create_and_push_tag "$tag"

  echo "==> Done. Tag ${tag} pushed (GitHub Actions release workflow will build multi-arch artifacts)."
}

cmd_release() {
  local ver tag target_triple archive_base archive_path sha_path head_commit
  ver="$(resolve_version release)"
  tag="v${ver}"
  target_triple="$(resolve_target)"
  head_commit="$(git rev-parse HEAD)"

  command -v gh >/dev/null 2>&1 || die "gh CLI is required for 'release' command"
  if [[ "$DRY_RUN" != "1" ]]; then
    gh auth status >/dev/null 2>&1 || die "gh CLI is not authenticated; run 'gh auth login' first"
  fi

  check_clean_worktree
  HC_VERSION="$ver" run_ci_if_enabled
  cmd_package "$ver"

  archive_base="http-connect-v${ver}-${target_triple}"
  archive_path="${DIST_DIR}/${archive_base}.tar.gz"
  sha_path="${archive_path}.sha256"

  local -a gh_args=(
    gh release create "$tag"
    "$archive_path" "$sha_path"
    --title "$tag"
    --target "$head_commit"
    --generate-notes
    --draft
  )
  if [[ "${tag%%+*}" == *-* ]]; then
    gh_args+=(--prerelease)
  fi

  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] ${gh_args[*]}"
    echo "[dry-run] (if a matching draft exists: gh release upload ${tag} ${archive_path} ${sha_path} --clobber)"
    return 0
  fi

  local remote_refs tagged_commit="" draft_target
  remote_refs=$(gh api "repos/{owner}/{repo}/git/matching-refs/tags/$tag" --jq '.[].ref')
  if grep -Fxq "refs/tags/$tag" <<< "$remote_refs"; then
    tagged_commit=$(gh api "repos/{owner}/{repo}/commits/refs/tags/$tag" --jq .sha)
    [[ "$tagged_commit" == "$head_commit" ]] || die "remote $tag points to $tagged_commit, not HEAD ($head_commit)"
  fi
  if draft_target=$(gh release view "$tag" --json isDraft,targetCommitish --jq 'select(.isDraft) | .targetCommitish' 2>&1); then
    [[ -n "$draft_target" ]] || die "only drafts can be updated locally; $tag is published or has no verifiable draft target"
    if [[ -z "$tagged_commit" ]]; then
      local draft_commit
      draft_commit=$(gh api "repos/{owner}/{repo}/commits/$draft_target" --jq .sha)
      [[ "$draft_commit" == "$head_commit" ]] || die "draft $tag targets $draft_commit, not HEAD ($head_commit)"
    fi
    echo "==> Updating assets in GitHub draft ${tag}"
    gh release upload "$tag" "$archive_path" "$sha_path" --clobber
  elif grep -qi "release not found" <<< "$draft_target"; then
    echo "==> Creating draft GitHub Release ${tag} targeting ${head_commit}"
    "${gh_args[@]}"
  else
    die "failed to query GitHub Release '${tag}': ${draft_target}"
  fi
}

main() {
  local subcmd="${1:-}"
  case "$subcmd" in
    version) resolve_version ;;
    release-version) resolve_version release ;;
    package)
      local ver
      ver="$(resolve_version)"
      cmd_package "$ver"
      ;;
    tag)     cmd_tag ;;
    release) cmd_release ;;
    -h|--help|help|"") usage ;;
    *) die "unknown command: '${subcmd}' (run with --help for usage)" ;;
  esac
}

main "$@"
