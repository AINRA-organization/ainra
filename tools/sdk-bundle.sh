#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# The SDK as one file for a browser: packages/sdk-ts bundled with @noble inlined, and a `Buffer` and an `inflateSync` of
# our own where Node's are missing (packages/sdk-ts/browser).
#
#   bash tools/sdk-bundle.sh OUT.js     write it to OUT.js
#   bash tools/sdk-bundle.sh --check    the published copies are this source's bundle, byte for byte, and answer the
#                                       vectors without Node's Buffer, as a browser runs them
#   bash tools/sdk-bundle.sh --write    make them so
#
# The copies are committed, so a fix in the SDK does not reach the pages by itself: until 0.11.0 the site served one built
# on 17 November 2026, without the fix for INC-2026-014 (D-133).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD SDK=packages/sdk-ts
COPIES=(site/vendor/ainra-sdk.js examples/verify-in-browser/ainra-sdk.js)

[ -x "$SDK/node_modules/.bin/esbuild" ] || { echo "→ installing build-time bundler (esbuild)…"; ( cd "$SDK" && npm install --prefer-offline --no-audit --no-fund --silent >/dev/null 2>&1 ); }
bundle() {
  ( cd "$SDK" && node_modules/.bin/esbuild browser/entry.ts --bundle --format=esm --platform=browser \
      --alias:node:zlib=./browser/zlib-shim.js --banner:js="$(cat browser/buffer-banner.js)" --log-level=warning ) > "$1"
}

case "${1:?an output file, --check or --write}" in
  --check | --write)
    fresh=$(mktemp); trap 'rm -f "$fresh"' EXIT
    bundle "$fresh"
    for c in "${COPIES[@]}"; do
      if cmp -s "$fresh" "$c"; then continue; fi
      [ "$1" = --write ] || { echo "✗ $c is not the bundle of packages/sdk-ts as it stands: bash tools/sdk-bundle.sh --write" >&2; exit 1; }
      cp "$fresh" "$c"; echo "wrote $c"
    done
    echo "SDK BUNDLE OK — ${#COPIES[@]} published copies are this source's bundle ($(wc -c < "$fresh") bytes)"
    node tools/browser-corpus.mjs "${COPIES[0]}" ;;
  /*) bundle "$1" ;;
  *) bundle "$ROOT/$1" ;;
esac
