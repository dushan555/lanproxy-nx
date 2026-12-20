#!/usr/bin/env bash
# Builds a release zip in dist/: files to extract to the SD card root
# (sysmodule with boot2 flag, overlay, example config).
# Usage: tools/package-release.sh <version>
set -euo pipefail
version="${1:?version}"
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

make sysmodule overlay

contents=switch/sysmodule/dist/atmosphere/contents/4200000000004C50
for f in "$contents/exefs.nsp" "$contents/toolbox.json" "$contents/flags/boot2.flag" switch/overlay/lanproxy-nx.ovl; do
  [[ -f "$f" ]] || { echo "missing $f"; exit 1; }
done

stage="dist/release/lanproxy-nx-$version"
rm -rf "$stage"
mkdir -p "$stage/atmosphere/contents" "$stage/switch/.overlays" "$stage/config/lanproxy-nx"
cp -R "$contents" "$stage/atmosphere/contents/"
cp switch/overlay/lanproxy-nx.ovl "$stage/switch/.overlays/"
cp switch/sysmodule/res/config.ini.example "$stage/config/lanproxy-nx/"

zip="dist/lanproxy-nx-$version.zip"
rm -f "$zip"
(cd "$stage" && zip -qrX "$root/$zip" atmosphere switch config)
echo "built $zip"
unzip -l "$zip"
