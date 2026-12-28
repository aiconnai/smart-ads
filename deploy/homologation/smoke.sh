#!/usr/bin/env bash
set -euo pipefail
for target in clock executor; do
  sh deploy/homologation/build-local.sh "$target"
  if [[ $target == clock ]]; then uid=10002; else uid=10001; fi
  tag="smart-ads-h23-$target:local"
  user=$(docker image inspect --format '{{.Config.User}}' "$tag")
  [[ "$user" == "h31_$target:h31_$target" ]]
  actual=$(docker run --rm --pull never --platform linux/amd64 --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --entrypoint sh "$tag" -ec 'echo "$(id -un):$(id -u):$(id -g)"')
  [[ "$actual" == "h31_$target:$uid:$uid" ]]
  code=0
  output=$(printf '%s' '{' | docker run --rm --pull never -i --platform linux/amd64 \
    --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /data:uid=$uid,gid=$uid,mode=0700 --tmpfs /authority:uid=$uid,gid=$uid,mode=0700 \
    "smart-ads-h23-$target:local" 2>&1) || code=$?
  if [[ $target == clock ]]; then
    [[ $code == 2 ]]
    jq -e '.error == "clock_startup_failed" and .effect_authorized == false' <<<"$output"
  else
    [[ $code == 1 ]]
    jq -e '.state == "BLOCKED" and .dispatch_available == false and .effect_authorized == false' <<<"$output"
  fi
done

for target in clock executor; do
  revision=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "smart-ads-h23-$target:local")
  [[ "$revision" == "$(git rev-parse HEAD)" ]]
  image=$(docker image inspect --format '{{.Id}}' "smart-ads-h23-$target:local")
  [[ $image =~ ^sha256:[0-9a-f]{64}$ ]]
  if [[ $target == clock ]]; then clock="$image"; else executor="$image"; fi
done
docker run --rm --pull never -i --platform linux/amd64 --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /data:uid=10002,gid=10002,mode=0700 \
  --entrypoint sh smart-ads-h23-clock:local -ec 'cat > /data/probe.py && python /data/probe.py' \
  < deploy/homologation/clock_probe.py

[[ "$clock" != "$executor" ]]
if [[ -n "${RUNNER_TEMP:-}" ]]; then
  jq -n --arg sha "$revision" --arg clock "$clock" --arg executor "$executor" \
    '{schema:"smart_ads/h31_image_configs/v1",sha:$sha,config_digests:{clock:$clock,executor:$executor},
      synthetic:true,effect_authorized:false}' > "$RUNNER_TEMP/h31-images.json"
fi
