#!/usr/bin/env bash
# Push verified OCI archives by exact version. Reuse a completed push on a release retry.
set -euo pipefail
out=${1:-dist/images}
registry=${2:?expected a destination registry namespace}
version=$(VERSION="${3:?expected a version}" "$(dirname "$0")/release.sh" release-version)
# SemVer build metadata uses '+' which OCI tags cannot contain.
tag=${version//+/_}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for bin in hc-client hc-server; do
  image="oci-archive:$out/$bin.tar"
  ref="$registry/$bin:$tag"
  skopeo inspect --raw "$image" > "$work/local"
  jq -e --arg version "$version" '.annotations["org.opencontainers.image.version"] == $version' \
    "$work/local" >/dev/null || { echo "Version mismatch for $ref" >&2; exit 1; }
  if skopeo inspect --raw "docker://$ref" > "$work/remote" 2>"$work/error"; then
    # A rebuild may refresh base layers. Only reuse an index for this source and
    # revision whose two tested executables match the current release archives.
    jq -se '
      def identity: [
        .annotations["org.opencontainers.image.source"],
        .annotations["org.opencontainers.image.revision"],
        .annotations["org.opencontainers.image.version"],
        .annotations["io.github.http-connect.binary.amd64"],
        .annotations["io.github.http-connect.binary.arm64"],
        ([.manifests[].platform | .os + "/" + .architecture] | sort)
      ];
      (.[0] | identity) as $expected |
      ($expected[0:5] | all(type == "string" and length > 0)) and
      (.[1] | identity) == $expected
    ' "$work/local" "$work/remote" >/dev/null || {
      echo "Refusing to replace an existing image for a different build: $ref" >&2
      exit 1
    }
    digest=$(skopeo manifest-digest "$work/remote")
  elif grep -Eqi 'manifest unknown|name unknown' "$work/error"; then
    skopeo copy --retry-times 3 --all --preserve-digests "$image" "docker://$ref"
    digest=$(skopeo manifest-digest "$work/local")
  else
    cat "$work/error" >&2
    exit 1
  fi
  skopeo inspect --raw "docker://$ref" > "$work/published"
  [[ $(skopeo manifest-digest "$work/published") == "$digest" ]]
  echo "$ref@$digest"
  printf '%s=%s\n' "${bin#hc-}" "$ref@$digest" >> "${GITHUB_OUTPUT:?}"
done
