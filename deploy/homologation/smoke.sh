#!/usr/bin/env bash
set -euo pipefail
for target in clock executor; do
  sh deploy/homologation/build-local.sh "$target"
  code=0
  output=$(printf '%s' '{' | docker run --rm --pull never -i --platform linux/amd64 \
    --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /data:uid=65532,gid=65532,mode=0700 --tmpfs /authority:uid=65532,gid=65532,mode=0700 \
    "smart-ads-h23-$target:local" 2>&1) || code=$?
  if [[ $target == clock ]]; then
    [[ $code == 2 ]]
    jq -e '.error == "clock_startup_failed" and .effect_authorized == false' <<<"$output"
  else
    [[ $code == 1 ]]
    jq -e '.state == "BLOCKED" and .dispatch_available == false and .effect_authorized == false' <<<"$output"
  fi
done
