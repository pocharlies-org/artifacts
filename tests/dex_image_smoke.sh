#!/usr/bin/env bash
# Smoke test of a built Dex image (dex/Dockerfile). Docker required; nothing is pushed.
#
#   tests/dex_image_smoke.sh <image> [<expected 40-hex revision>]
#
# Checks: OCI labels (source; revision when given; version v2.46.1), numeric non-root user
# 65532:65532, no shell / docker-entrypoint / gomplate in the image, `dex version` prints
# Dex Version: v2.46.1; then starts the image the way the chart and compose run it (read-only
# root filesystem, uid/gid 65532, no capabilities, no privilege escalation, a minimal config
# mounted read-only at /etc/dex/config.yaml) and expects /dex/healthz 200 on the published
# 5556, the process running as 65532:65532 and no file written.
set -euo pipefail

image="${1:?usage: $0 <image> [<expected revision>]}"
want_rev="${2:-}"
fail() { echo "FAIL: $*" >&2; exit 1; }

label() { docker image inspect --format "{{ index .Config.Labels \"$1\" }}" "$image"; }
src="$(label org.opencontainers.image.source)"
rev="$(label org.opencontainers.image.revision)"
ver="$(label org.opencontainers.image.version)"
title="$(label org.opencontainers.image.title)"
[ -n "$src" ] || fail "label org.opencontainers.image.source is empty"
if [ -n "$want_rev" ] && [ "$rev" != "$want_rev" ]; then
  fail "label org.opencontainers.image.revision is '$rev', expected '$want_rev'"
fi
[ "$ver" = "v2.46.1" ] || fail "label org.opencontainers.image.version is '$ver', expected v2.46.1"
[ "$title" = "artifacts-dex" ] || fail "label org.opencontainers.image.title is '$title', expected artifacts-dex"
user="$(docker image inspect --format '{{.Config.User}}' "$image")"
[ "$user" = "65532:65532" ] || fail "image user is '$user', expected 65532:65532"
echo "labels: source=$src revision=${rev:-<empty>} version=$ver title=$title; user=$user"

# No shell, no docker-entrypoint, no gomplate: each exec must fail because the binary is absent.
for missing in /bin/sh /bin/bash /usr/local/bin/docker-entrypoint /usr/local/bin/gomplate; do
  if docker run --rm --network none --entrypoint "$missing" "$image" --version >/dev/null 2>&1; then
    fail "the image contains $missing"
  fi
done
echo "absent as required: shell, docker-entrypoint, gomplate"

out="$(docker run --rm --read-only --network none --user 65532:65532 --cap-drop ALL \
  --security-opt no-new-privileges "$image" version)"
grep -q '^Dex Version: v2.46.1$' <<<"$out" || fail "dex version printed '$out'"
echo "dex version: $(head -1 <<<"$out")"

work="$(mktemp -d)"
name="dex-smoke-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
chmod 0755 "$work"
cat > "$work/config.yaml" <<'EOF'
issuer: http://127.0.0.1:5556/dex
storage:
  type: memory
web:
  http: 0.0.0.0:5556
enablePasswordDB: false
staticClients:
  - id: smoke-client
    secret: smoke-secret-not-a-real-secret
    name: smoke
    redirectURIs:
      - "http://127.0.0.1:5556/callback"
# Dex refuses to start without a connector; authproxy makes no network call at startup.
connectors:
  - type: authproxy
    id: smoke
    name: smoke
EOF
chmod 0444 "$work/config.yaml"

docker run -d --name "$name" --read-only --user 65532:65532 --cap-drop ALL \
  --security-opt no-new-privileges \
  -p 127.0.0.1::5556 \
  -v "$work:/etc/dex:ro" \
  "$image" >/dev/null
addr="$(docker port "$name" 5556/tcp | head -1)"

code() { curl -s -o /dev/null -w '%{http_code}' "http://$1$2" || true; }
for _ in $(seq 1 30); do
  [ "$(code "$addr" /dex/healthz)" = 200 ] && break
  [ "$(docker inspect --format '{{.State.Running}}' "$name")" = true ] \
    || { docker logs "$name" >&2; fail "dex exited"; }
  sleep 1
done
got="$(code "$addr" /dex/healthz)"
[ "$got" = 200 ] || { docker logs "$name" >&2; fail "GET /dex/healthz on $addr answered $got, expected 200"; }
echo "GET /dex/healthz on $addr -> $got"

# The container has one process, the dex binary started by the image; check its runtime uid/gid.
ids="$(docker top "$name" -eo pid,uid,gid,args | awk 'NR==2 {print $2, $3}')"
[ "$ids" = "65532 65532" ] || fail "the dex process runs as '$ids', expected 65532 65532"
changed="$(docker diff "$name")"
[ -z "$changed" ] || fail "files written in the container: $changed"
echo "process uid/gid: $ids; read-only root filesystem, no file written"
echo "OK: $image"
