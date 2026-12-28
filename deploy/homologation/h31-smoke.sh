#!/usr/bin/env bash
# No publishing. The host keeps the test-only signing keys outside both images.
set -euo pipefail
dir=$(mktemp -d "${RUNNER_TEMP:?}/h31.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
PYTHONPATH=src:. python3 -m tests.runtime_host.h31_oci_fixture "$dir" "$RUNNER_TEMP/h31-images.json"
executor=$(jq -er '.config_digests.executor' "$RUNNER_TEMP/h31-images.json")
docker run --rm --pull never -i --platform linux/amd64 --network none --user 10003:10003 --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /authority:uid=10003,gid=10003,mode=0700 \
  --mount "type=bind,src=$dir/trusted.json,dst=/trusted.json,readonly" \
  --entrypoint sh "$executor" -ec '
    umask 077
    cp /trusted.json /authority/trusted.json
    cat > /authority/request
    python -m tools.runtime_host.h31_rehearsal /authority < /authority/request
    code=0
    python -m tools.runtime_host.h31_rehearsal /authority < /authority/request || code=$?
    test "$code" = 1
  ' < "$dir/request.json" | jq -se '
    length == 2 and .[0].state == "VERIFIED_OFFLINE" and .[1].state == "BLOCKED" and
    .[0].reason_code == "OK" and .[1].reason_code == "RUN_ALREADY_RESERVED" and
    (.[0].digests.synthetic_run_digest | test("^sha256:[0-9a-f]{64}$")) and
    .[0].digests.synthetic_run_digest == .[1].digests.synthetic_run_digest and
    all(.[]; .synthetic == true and .operational == "BLOCKED" and .dispatch_available == false
      and .retry == false and .release == false and .effect_authorized == false)'
