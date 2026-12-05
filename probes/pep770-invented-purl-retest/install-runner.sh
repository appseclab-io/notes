#!/bin/sh
# Installs the dependencies of a cdxgen checkout from its own lockfile, once, with the network on. It runs in the
# 13.9.0 image, whose corepack fetches the pnpm version the checkout's packageManager field pins (12.25.1 for
# cdb9f7a). No install script runs. The scans that follow (run-master.sh, run-fetch-license.sh, run-qs08.sh) run
# with the network off and mount the checkout read-only.
#
#   sh install-runner.sh /path/to/cdxgen-checkout
set -eu
RUNNER=$1
docker run --rm -e COREPACK_ENABLE_DOWNLOAD_PROMPT=0 -e CI=true -v "$RUNNER:/src" -w /src --entrypoint sh \
  ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 -c \
  'node --version && corepack pnpm --version && corepack pnpm install --frozen-lockfile --prod --ignore-scripts --reporter=append-only'
