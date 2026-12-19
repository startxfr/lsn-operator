#!/usr/bin/env bash
# Copyright 2026 STARTX.
# SPDX-License-Identifier: MIT
#
# grist-test-chart.sh packages the Grist chart of the tests from a pinned commit of the fork lsn-grist-core, and writes the
# manifest that a test compares the archive with (internal/apps/grist/testdata/grist-chart.sha256): the fork commit, and the
# SHA-256 of every file of the archive. Every file but Chart.yaml (which helm writes again) must equal the file of the commit.
#
# Usage: hack/grist-test-chart.sh <clone of lsn-grist-core> <commit>
set -euo pipefail

if [ "$#" -ne 2 ]; then
	echo "usage: $0 <clone of lsn-grist-core> <commit>" >&2
	exit 2
fi
fork=$1
commit=$2
here=$(cd "$(dirname "$0")/.." && pwd)
out=$here/internal/apps/grist/testdata
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

full=$(git -C "$fork" rev-parse --verify "$commit^{commit}")
git -C "$fork" archive "$full" src/helm/grist | tar -x -C "$work"
helm package "$work/src/helm/grist" -d "$work/pkg" >/dev/null
tgz=$(ls "$work"/pkg/grist-*.tgz)
mkdir -p "$work/unpacked"
tar -xzf "$tgz" -C "$work/unpacked"

# The archive holds the files of the commit, and nothing else.
(cd "$work/src/helm" && find grist -type f | sort) >"$work/want"
(cd "$work/unpacked" && find grist -type f | sort) >"$work/got"
if ! diff -u "$work/want" "$work/got"; then
	echo "the archive does not hold the files of the commit" >&2
	exit 1
fi
while read -r f; do
	if [ "$f" != grist/Chart.yaml ] && ! cmp -s "$work/src/helm/$f" "$work/unpacked/$f"; then
		echo "$f differs from the commit" >&2
		exit 1
	fi
done <"$work/got"

cp "$tgz" "$out/"
{
	echo "# fork lsn-grist-core $full"
	(cd "$work/unpacked" && sort "$work/got" | xargs sha256sum)
} >"$out/grist-chart.sha256"
echo "wrote $out/$(basename "$tgz") and $out/grist-chart.sha256 from $full"
