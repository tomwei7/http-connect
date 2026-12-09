#!/usr/bin/env bash
# Package both architectures from the release archives and verify the exported images.
set -euo pipefail
dist=$(realpath "${1:-dist}")
out=$(realpath -m "${2:-dist/images}")
work=$(mktemp -d)
container=
cleanup() {
  if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null; fi
  rm -rf "$work"
}
trap cleanup EXIT
mkdir -p "$out"

targets=(x86_64-unknown-linux-musl aarch64-unknown-linux-musl)
arches=(amd64 arm64)
for i in "${!targets[@]}"; do
  target=${targets[i]}
  arch=${arches[i]}
  archives=("$dist"/http-connect-v*-"$target".tar.gz)
  if [[ ${#archives[@]} != 1 || ! -f ${archives[0]} ]]; then
    echo "Expected exactly one release archive for $target in $dist" >&2
    exit 1
  fi
  archive=${archives[0]##*/}
  (cd "$dist" && sha256sum -c "$archive.sha256")
  root=${archive%.tar.gz}
  mkdir -p "$work/context/$arch"
  for bin in hc-client hc-server; do
    tar -xOf "$dist/$archive" "$root/$bin" > "$work/context/$arch/$bin"
    chmod 755 "$work/context/$arch/$bin"
  done
done

version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml","rb"))["package"]["version"])')
revision=$(git rev-parse HEAD)
source="https://github.com/${GITHUB_REPOSITORY:-tomwei7/http-connect}"
for bin in hc-client hc-server; do
  annotations=()
  for arch in "${arches[@]}"; do
    sum=$(sha256sum "$work/context/$arch/$bin")
    annotations+=(--annotation "index:io.github.http-connect.binary.$arch=${sum%% *}")
  done
  docker buildx build --platform linux/amd64,linux/arm64 --target "${bin#hc-}" \
    --file containers/Dockerfile --provenance=false \
    --label "org.opencontainers.image.source=$source" \
    --label "org.opencontainers.image.revision=$revision" \
    --label "org.opencontainers.image.version=$version" \
    --annotation "index:org.opencontainers.image.source=$source" \
    --annotation "index:org.opencontainers.image.revision=$revision" \
    "${annotations[@]}" --output "type=oci,dest=$out/$bin.tar" "$work/context"
  image="oci-archive:$out/$bin.tar"
  skopeo inspect --raw "$image" | jq -e \
    '[.manifests[].platform | .os + "/" + .architecture] | sort == ["linux/amd64","linux/arm64"]' >/dev/null
  for arch in "${arches[@]}"; do
    tag="$bin:test-$arch"
    skopeo --override-os linux --override-arch "$arch" copy "$image" "docker-archive:$work/load.tar:$tag"
    docker load --input "$work/load.tar"
    rm "$work/load.tar"
    container=$(docker create --platform "linux/$arch" "$tag" --version)
    docker cp "$container:/usr/local/bin/$bin" "$work/installed"
    cmp "$work/context/$arch/$bin" "$work/installed"
    actual=$(docker start -a "$container")
    echo "linux/$arch: $actual"
    [[ "$actual" == "$bin $version" ]]
    [[ $(docker inspect -f '{{.State.ExitCode}} {{.Config.User}}' "$container") == '0 65532:65532' ]]
    docker rm "$container" >/dev/null
    container=
  done
done
