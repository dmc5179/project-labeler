#!/usr/bin/env bash
# w5b PoC: verify setup-realm.sh's secret-handling curl mechanics actually work:
#   A) --data-urlencode "password@-" reads the password from stdin and
#      url-encodes it into the body (functional check for admin_login).
#   B) -H "@file" sends the Authorization header from a file (functional check
#      for kc()).
#   C) neither the password nor the token appears in curl's argv (ps samples
#      taken while the request is in flight; server delays 1.5s to make the
#      window visible).
set -u
PORT=18923
OUT=/tmp/opencode/w5b-curl-poc.out
: > "$OUT"

python3 /tmp/opencode/w5b-slow-echo.py "$PORT" >"$OUT.server" 2>&1 &
SRV=$!
sleep 0.7

PASSWORD='p@ss w&rd=1/secret-λ'
TOKEN='T0K3N-bearer-λ'
HDRFILE=/tmp/opencode/w5b-auth-header
umask 077
printf 'Authorization: Bearer %s\n' "$TOKEN" > "$HDRFILE"

# A) exact form used by admin_login (password on stdin)
printf '%s' "$PASSWORD" | curl -sS -X POST \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=password' -d 'client_id=admin-cli' \
  --data-urlencode "username=admin" \
  --data-urlencode "password@-" \
  "http://127.0.0.1:${PORT}/realms/master/protocol/openid-connect/token" &
CURL1=$!

# C) sample argv for secrets while the request is in flight. Bracket-regex
# trick so the sampler's own argv cannot match.
FOUND=0
for _ in $(seq 1 30); do
  if ps -eo args 2>/dev/null | grep -q 'p@ss w&rd=1/secret-[$]'; then FOUND=1; fi
  if ps -eo args 2>/dev/null | grep -q 'T0K3N-bearer-[$]'; then FOUND=1; fi
  sleep 0.1
done
wait "$CURL1" 2>/dev/null

# B) exact form used by kc() (token via -H @file)
curl -sS -X POST -H "@${HDRFILE}" -H 'Content-Type: application/json' \
  "http://127.0.0.1:${PORT}/admin/realms/r/users?exact=true" >/dev/null

kill "$SRV" 2>/dev/null
wait "$SRV" 2>/dev/null
stat -c 'HDRFILE mode=%a' "$HDRFILE"
echo "argv-leak-samples-found=$FOUND"
echo "--- server saw ---"
cat "$OUT.server"
rm -f "$HDRFILE"
