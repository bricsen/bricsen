#!/usr/bin/env bash
# Builds the downloads of one release into an empty folder: bricsen for each
# platform, packed with the license, and one file of SHA-256 digests.
#
#   scripts/release.sh OUT
#
# The version is the one cmd/bricsen/version.go states. Nothing here signs or
# publishes: .github/workflows/release.yml does that with what this leaves.
# The same commit gives the same bytes wherever this runs, so anyone can
# build a release again and compare digests.
set -euo pipefail

out=${1:?"usage: scripts/release.sh OUT"}
cd "$(dirname "$0")/.."

version=$(sed -n 's/^const Version = "\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)"$/\1/p' cmd/bricsen/version.go)
if [ -z "$version" ]; then
  echo "release.sh: cmd/bricsen/version.go states no version as MAJOR.MINOR.PATCH" >&2
  exit 1
fi

mkdir -p "$out"
if [ -n "$(ls -A "$out")" ]; then
  echo "release.sh: $out is not empty" >&2
  exit 1
fi
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Every file in an archive carries this time, so that the time of the build
# does not change the archive: the time of the commit, or the time given
# as BRICSEN_RELEASE_TIME, or 1980 with neither.
stamp=${BRICSEN_RELEASE_TIME:-$(git log -1 --format=%cI 2>/dev/null || echo 1980-01-01T00:00:00Z)}

for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${target%/*}
  arch=${target#*/}
  name="bricsen-$version-$os-$arch"
  exe=bricsen
  if [ "$os" = windows ]; then exe=bricsen.exe; fi
  mkdir "$work/$name"
  # No C code, and no path of this machine in the program. The commit is
  # left out as well: a copy of the source without its history must give
  # the same bytes.
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch GOFLAGS=-mod=readonly \
    go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$work/$name/$exe" ./cmd/bricsen
  cp LICENSE "$work/$name/LICENSE"
  # Whatever the caller's umask, the folder and the files have one mode.
  chmod 755 "$work/$name" "$work/$name/$exe"
  chmod 644 "$work/$name/LICENSE"
  touch -d "$stamp" "$work/$name/$exe" "$work/$name/LICENSE" "$work/$name"
  if [ "$os" = windows ]; then
    # -X leaves out the owner and extra times. The zip format keeps local
    # time, so the zone is fixed.
    (cd "$work" && TZ=UTC zip -q -X "$out/$name.zip" "$name/LICENSE" "$name/$exe")
  else
    tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mtime="$stamp" \
      -cf - "$name" | gzip -n -9 > "$out/$name.tar.gz"
  fi
done

(cd "$out" && sha256sum bricsen-"$version"-* > "bricsen-$version.sha256")
echo "$version"
