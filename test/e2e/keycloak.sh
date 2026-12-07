#!/usr/bin/env bash
#
# End-to-end test: local Keycloak in podman + deploy/keycloak/setup-realm.sh +
# the real lookup code (go test -tags e2e ./test/e2e).
#
# Optional env: KEYCLOAK_IMAGE (default quay.io/keycloak/keycloak:26.8.2)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

IMAGE="${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.8.2}"
NAME="project-labeler-keycloak-e2e"
WORK="test/e2e/.work"
# Absolute so the Go test (run from its own package dir) can read it too.
SECRET_FILE="$PWD/$WORK/client-secret"
CID=""
READY=0

cleanup() {
  if [ -n "$CID" ]; then
    podman rm -f "$CID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

mkdir -p "$WORK"

echo "==> Pulling $IMAGE"
podman pull -q "$IMAGE" >/dev/null

# Test-only credentials: throwaway Keycloak in dev mode, bound to localhost, deleted after the test.
echo "==> Starting Keycloak on a random localhost port"
CID="$(podman run -d --name "$NAME" -P \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
  -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  "$IMAGE" start-dev)"

PORT_LINE="$(podman port "$NAME" 8080/tcp | head -n1)"
PUBLISH_HOST="${PORT_LINE%%:*}"
PORT="${PORT_LINE##*:}"
KC_URL="http://127.0.0.1:${PORT}"
echo "    container $NAME, ${PUBLISH_HOST}:${PORT} -> 8080/tcp"

echo "==> Waiting up to 180s for ${KC_URL}/realms/master"
for _ in $(seq 1 180); do
  if curl -fs -o /dev/null "$KC_URL/realms/master"; then READY=1; break; fi
  if ! podman ps --format '{{.Names}}' | grep -qx "$NAME"; then
    echo "ERROR: Keycloak container exited" >&2
    podman logs --tail 50 "$NAME" >&2 || true
    exit 1
  fi
  sleep 1
done
if [ "$READY" != "1" ]; then
  echo "ERROR: Keycloak not ready after 180s" >&2
  podman logs --tail 50 "$NAME" >&2 || true
  exit 1
fi
echo "    Keycloak is ready"

run_setup() {
  echo "==> setup-realm.sh ($1)"
  KEYCLOAK_URL="$KC_URL" \
  KEYCLOAK_ADMIN_USER=admin \
  KEYCLOAK_ADMIN_PASSWORD=admin \
  REALM=e2e \
  CLIENT_ID=project-labeler \
  ATTRIBUTE=project \
  SECRET_FILE="$SECRET_FILE" \
    bash deploy/keycloak/setup-realm.sh \
      --create-realm \
      --test-user bob=PROJECT-42 \
      --test-user carol=
}

run_setup "first run"
rm -f "$WORK/secret-after-first-run"
cp "$SECRET_FILE" "$WORK/secret-after-first-run"

echo "==> Go e2e test (run 1)"
KC_URL="$KC_URL" KC_REALM=e2e KC_CLIENT_ID=project-labeler \
KC_SECRET_FILE="$SECRET_FILE" \
  go test -tags e2e ./test/e2e -v -count=1

run_setup "second run: idempotency"

echo "==> Go e2e test (run 2, after idempotent re-setup)"
KC_URL="$KC_URL" KC_REALM=e2e KC_CLIENT_ID=project-labeler \
KC_SECRET_FILE="$SECRET_FILE" \
  go test -tags e2e ./test/e2e -v -count=1

if cmp -s "$SECRET_FILE" "$WORK/secret-after-first-run"; then
  echo "==> client secret unchanged across runs (no rotation)"
else
  echo "WARNING: client secret changed between setup runs" >&2
fi
rm -f "$WORK/secret-after-first-run"

echo "==> e2e OK"
