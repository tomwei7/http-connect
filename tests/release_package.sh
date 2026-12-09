#!/usr/bin/env bash
# Interleave a second Cargo build between the package build and archive staging.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/scripts" "$work/src/bin"
cp scripts/release.sh "$work/scripts/"
cp Makefile "$work/"
cd "$work"
touch README.md
cat > Cargo.toml <<'TOML'
[package]
name = "package-fixture"
edition = "2021"
publish = false
TOML
for bin in hc-client hc-server; do
  cat > "src/bin/$bin.rs" <<'RS'
fn main() {
    println!("{} {}", env!("CARGO_BIN_NAME"), env!("HC_VERSION"));
}
RS
done
export REAL_CARGO="${CARGO:-cargo}"
cat > interleaved-build <<'SH'
#!/usr/bin/env bash
set -eu
"$REAL_CARGO" "$@"
# The first Cargo process has released its lock, but packaging has not copied the binaries.
make build-release VERSION=2.0.0 CARGO="$REAL_CARGO"
SH
chmod +x interleaved-build
export CARGO_TARGET_DIR="$work/target" DIST_DIR="$work/dist" SKIP_BUILD=0
# This fixture exercises the host build in its own directories, including its nested make.
unset MAKEFLAGS MFLAGS MAKEOVERRIDES TARGET CARGO_FLAGS CARGO_BUILD_TARGET
VERSION=1.0.0 CARGO="$work/interleaved-build" scripts/release.sh package
cd "$DIST_DIR"
sha256sum -c -- *.tar.gz.sha256
tar -xzf ./*.tar.gz
root="http-connect-v1.0.0-$(rustc -vV | awk '/^host:/ {print $2}')"
for bin in hc-client hc-server; do
  [[ $("$CARGO_TARGET_DIR/release/$bin" --version) == "$bin 2.0.0" ]]
  [[ $("./$root/$bin" --version) == "$bin 1.0.0" ]]
done

# Only the isolated package outputs have the requested version.
VERSION=1.0.0 SKIP_BUILD=1 CARGO=/bin/false "$work/scripts/release.sh" package
sha256sum -c -- *.tar.gz.sha256
