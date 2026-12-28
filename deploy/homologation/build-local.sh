#!/bin/sh
# Synthetic only. Build from committed sources. Never publish or start machines.
set -eu
case "${1:-}" in
  clock|executor) target=$1 ;;
  *) exit 2 ;;
esac
git archive HEAD deploy/homologation/Containerfile docs/adr/ADR-0001-smart-ads-read-gateway.md src/smart_ads tools | docker build --label "org.opencontainers.image.revision=$(git rev-parse HEAD)" --platform linux/amd64 --network none --target "$target" \
  --file deploy/homologation/Containerfile --tag "smart-ads-h23-$target:local" -
