#!/usr/bin/env bash
# Runs a built image the way a user would and checks it: scripts/docker-smoke.sh <image>
set -euo pipefail

image=${1:?usage: docker-smoke.sh <image>}
name=hookrelay-smoke-$$
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*" >&2
  docker logs "$name" 2>&1 | tail -20 >&2 || true
  exit 1
}

wait_healthy() {
  # The port can change when the container starts again.
  url=http://$(docker port "$name" 8080/tcp | head -n 1)
  for _ in $(seq 1 50); do
    curl -fsS "$url/health" >/dev/null 2>&1 && return
    sleep 0.2
  done
  fail "no answer on /health"
}

# 1. Without a key it must exit, not serve an open API.
if out=$(timeout 20 docker run --rm --name "$name" "$image" 2>&1); then
  fail "it started without an API key"
fi
grep -q "without an API key" <<<"$out" || fail "unexpected message without a key: $out"
echo "ok: refuses to start without an API key"

# 2. With a key it runs as an ordinary user, asks for the key and can write to the volume.
docker run -d --name "$name" -p 127.0.0.1::8080 -v "$name:/data" \
  -e HOOKRELAY_API_KEY=smoke-key "$image" >/dev/null
wait_healthy
uid=$(docker exec "$name" id -u)
[ "$uid" != 0 ] || fail "it runs as root"
echo "ok: runs as uid $uid"

code=$(curl -s -o /dev/null -w '%{http_code}' "$url/v1/endpoints")
[ "$code" = 401 ] || fail "/v1/endpoints without the key answered $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "$url/v1/endpoints" \
  -H 'Authorization: Bearer smoke-key' -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/smoke"}')
[ "$code" = 201 ] || fail "creating an endpoint answered $code"
echo "ok: the API needs the key, and the volume is writable"

# 3. `docker stop` must end it cleanly. Exit code 137 means it was killed after the timeout.
docker stop -t 10 "$name" >/dev/null
code=$(docker inspect -f '{{.State.ExitCode}}' "$name")
[ "$code" = 0 ] || fail "docker stop ended with exit code $code"
echo "ok: docker stop shuts it down cleanly"

# 4. The data is still there after a restart.
docker start "$name" >/dev/null
wait_healthy
curl -fsS "$url/v1/endpoints" -H 'Authorization: Bearer smoke-key' | grep -q example.com/smoke ||
  fail "the endpoint was lost after a restart"
echo "ok: data survives a restart"
