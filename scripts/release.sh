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
  package   Build release binaries (unless SKIP_BUILD=1) and create .tar.gz + .sha256 in DIST_DIR
  tag       Recommended CI release flow: run CI checks, verify clean git tree and Cargo.toml
            version, create annotated v<version> tag, and push it to trigger GitHub Actions
            multi-arch musl builds and GitHub Release publishing
  release   Local draft release flow: run CI checks, build & package locally, and create a
            DRAFT GitHub Release (or upload local assets to an existing release) via gh CLI
            without pushing a git tag (so it does not race with .github/workflows/release.yml)

Environment variables:
  VERSION       Override archive version for 'package' only (with or without leading 'v')
  TARGET        Rust target triple (defaults to host triple from `rustc -vV`)
  DIST_DIR      Output directory for archives (default: dist)
  CARGO         Cargo executable (default: cargo)
  CARGO_FLAGS   Extra flags passed to cargo build
  DRY_RUN=1     Print git/gh mutation commands instead of executing them
  SKIP_CI=1     Skip `make ci` before tagging/releasing
  SKIP_BUILD=1  Skip `cargo build` during `package` (reuse existing release binaries)
  ALLOW_DIRTY=1 Allow tagging/releasing with uncommitted changes (not recommended)
EOF
}

die() {
  echo "error: $*" >&2
  exit 1
}

read_crate_version() {
  awk '
    /^\[package\]/ { in_pkg = 1; next }
    /^\[/          { in_pkg = 0 }
    in_pkg && /^[[:space:]]*version[[:space:]]*=/ {
      if (match($0, /"[^"]+"/)) {
        print substr($0, RSTART + 1, RLENGTH - 2)
        exit
      }
    }
  ' Cargo.toml
}

resolve_version() {
  local allow_override="${1:-0}"
  local crate_ver raw
  crate_ver="$(read_crate_version)"
  [[ -n "$crate_ver" ]] || die "failed to determine package version from Cargo.toml"

  if [[ -n "${VERSION:-}" ]]; then
    raw="${VERSION#v}"
    if [[ "$allow_override" != "1" && "$raw" != "$crate_ver" ]]; then
      die "VERSION (${raw}) does not match Cargo.toml version (${crate_ver}); bump Cargo.toml first"
    fi
  else
    raw="$crate_ver"
  fi

  if [[ ! "$raw" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
    die "invalid semantic version: '$raw'"
  fi
  echo "$raw"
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

cmd_package() {
  local ver target_triple bin_dir archive_base stage_dir archive_path sha_path
  ver="$(resolve_version 1)"
  target_triple="$(resolve_target)"
  [[ -n "$target_triple" ]] || die "failed to determine Rust target triple"

  if [[ -n "$TARGET" ]]; then
    bin_dir="${CARGO_TARGET_DIR}/${TARGET}/release"
  else
    bin_dir="${CARGO_TARGET_DIR}/release"
  fi

  if [[ "$SKIP_BUILD" != "1" ]]; then
    local -a cmd=("$CARGO" build --release --bins)
    if [[ -n "$TARGET" ]]; then
      cmd+=(--target "$TARGET")
    fi
    if [[ -n "$CARGO_FLAGS" ]]; then
      local -a extra_flags=()
      read -r -a extra_flags <<< "$CARGO_FLAGS"
      cmd+=("${extra_flags[@]}")
    fi
    echo "==> Building release binaries: ${cmd[*]}"
    "${cmd[@]}"
  fi

  for bin in "${BINS[@]}"; do
    [[ -x "${bin_dir}/${bin}" ]] || die "expected binary not found or not executable: ${bin_dir}/${bin}"
  done

  mkdir -p "$DIST_DIR"
  archive_base="http-connect-v${ver}-${target_triple}"
  STAGE_PARENT="$(mktemp -d)"
  stage_dir="${STAGE_PARENT}/${archive_base}"

  mkdir -p "${stage_dir}/examples"
  for bin in "${BINS[@]}"; do
    install -m 755 "${bin_dir}/${bin}" "${stage_dir}/${bin}"
  done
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
  ver="$(resolve_version 0)"
  tag="v${ver}"

  check_clean_worktree
  run_ci_if_enabled
  create_and_push_tag "$tag"

  echo "==> Done. Tag ${tag} pushed (GitHub Actions release workflow will build multi-arch artifacts)."
}

cmd_release() {
  local ver tag target_triple archive_base archive_path sha_path head_commit
  ver="$(resolve_version 0)"
  tag="v${ver}"
  target_triple="$(resolve_target)"
  head_commit="$(git rev-parse HEAD)"

  command -v gh >/dev/null 2>&1 || die "gh CLI is required for 'release' command"
  if [[ "$DRY_RUN" != "1" ]]; then
    gh auth status >/dev/null 2>&1 || die "gh CLI is not authenticated; run 'gh auth login' first"
  fi

  check_clean_worktree
  run_ci_if_enabled
  cmd_package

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
  if [[ "$tag" == *-* ]]; then
    gh_args+=(--prerelease)
  fi

  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] ${gh_args[*]}"
    echo "[dry-run] (if release '${tag}' already exists: gh release upload ${tag} ${archive_path} ${sha_path} --clobber)"
    return 0
  fi

  local view_err
  if view_err="$(gh release view "$tag" 2>&1 >/dev/null)"; then
    echo "==> GitHub Release ${tag} already exists; uploading local assets with --clobber"
    gh release upload "$tag" "$archive_path" "$sha_path" --clobber
  elif grep -qi "release not found" <<< "$view_err"; then
    echo "==> Creating draft GitHub Release ${tag} targeting ${head_commit}"
    "${gh_args[@]}"
  else
    die "failed to query GitHub Release '${tag}': ${view_err}"
  fi
}

main() {
  local subcmd="${1:-}"
  case "$subcmd" in
    package) cmd_package ;;
    tag)     cmd_tag ;;
    release) cmd_release ;;
    -h|--help|help|"") usage ;;
    *) die "unknown command: '${subcmd}' (run with --help for usage)" ;;
  esac
}

main "$@"
