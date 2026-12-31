#!/usr/bin/env bash
# SPDX-License-Identifier: ISC
# Builds the mmio plugin for every donor in donors.txt.
# Run gen_ranges.py first if the okaihen table changed. Needs DEVKITPRO and
# libkaihen built (make -C libkaihen).
set -euo pipefail
cd "$(dirname "$0")/.."
export DEVKITPRO="${DEVKITPRO:-C:/devkitPro}"
while read -r folder donor; do
    [ -n "$folder" ] || continue
    make FOLDER="$folder" DONOR="$donor"
done < donors.txt
ls -d build/mmio-*/
