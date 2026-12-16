#!/usr/bin/env bash
# Builds the image fixtures with the tools the fixtures of gomount are built
# with: mke2fs and debugfs of e2fsprogs, mkntfs and ntfscp of ntfs-3g.
set -euo pipefail
export LC_ALL=C TZ=UTC

cd "$(dirname "$0")/../internal/evidencetest/testdata"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

tree="${work}/tree"
mkdir -p "${tree}/srv/work" "${tree}/home/alice/drop" "${tree}/home/bob/drop"
cp linux/* "${tree}/srv/work/"
printf '#!/bin/sh\nid\nuname -a\n' >"${tree}/home/alice/drop/enum.sh"
printf '#!/bin/sh\ncurl -s http://198.51.100.7/stage2 -o /tmp/stage2\n' >"${tree}/home/bob/drop/pull.sh"
ln -s enum.sh "${tree}/home/alice/drop/again.sh"
ln -s work "${tree}/srv/linked"

image="${work}/linux.img"
truncate -s 1m "${image}"
# An inode of 256 bytes keeps the time a file was made, which one of 128 does not.
mke2fs -q -F -t ext4 -O ^has_journal -b 1024 -I 256 -N 64 -m 0 -L evidence \
  -U 5107a0b0-0000-4000-8000-000000000066 -d "${tree}" "${image}"

# stamp <path> <modified> <created>, each as YYYYMMDDHHMMSS in UTC.
stamp() {
  for field in mtime ctime atime; do
    debugfs -w -R "sif $1 ${field} $2" "${image}" >/dev/null 2>&1
  done
  debugfs -w -R "sif $1 crtime $3" "${image}" >/dev/null 2>&1
}

# A file of the fixture was made at the time in its name and last changed three seconds on.
while IFS='"' read -r _ name _ modified _; do
  [[ -n "${name}" && -n "${modified}" ]] || continue
  at="$(date -u -d "${modified}" +%Y%m%d%H%M%S)"
  made="$(date -u -d "${modified} - 3 seconds" +%Y%m%d%H%M%S)"
  stamp "/srv/work/${name}" "${at}" "${made}"
done <linux.times.json

# A dropped file is older than its arrival: it was last changed long before it was made here.
stamp /home/alice/drop/enum.sh 20250301080000 20261022094000
stamp /home/bob/drop/pull.sh 20261022094500 20261022094400

gzip -9 -n -c "${image}" >linux.img.gz
echo "linux.img.gz: $(sha256sum <"${image}" | cut -d' ' -f1)"

# An NTFS volume that holds the `tooling` fixture in its root, built as the
# tests of gomount build theirs.
image="${work}/windows.img"
truncate -s 2m "${image}"
mkntfs -q -F -f -s 512 -c 512 -L evidence "${image}" >/dev/null 2>&1
for file in tooling/*; do
  ntfscp -q "${image}" "${file}" "$(basename "${file}")" >/dev/null
done
gzip -9 -n -c "${image}" >windows.img.gz
echo "windows.img.gz: $(sha256sum <"${image}" | cut -d' ' -f1)"
