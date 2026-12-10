#!/usr/bin/env bash
#
# Configure an existing Keycloak realm for project-labeler's user lookup
# (internal/lookup/keycloak.go) using the Admin REST API only (curl + jq,
# no kcadm).
#
# What it does (idempotent — safe to rerun):
#   1. gets an admin token (master realm, admin-cli, password grant);
#   2. declares ATTRIBUTE in the realm user profile (Keycloak 24+), with
#      view/edit permissions for admins only;
#   3. creates or updates the confidential client CLIENT_ID
#      (service accounts on, standard flow and direct access grants off) and
#      assigns the built-in "kc-admin-api" default client scope (required by
#      the Admin REST API audience check in Red Hat build of Keycloak 26.6.8+ and Keycloak 26.8.2+; a no-op on
#      older versions that lack the scope);
#   4. assigns ONLY the realm-management "view-users" client role to the
#      client's service-account user (extra roles are removed);
#   5. writes the client secret to SECRET_FILE (mode 600, never printed;
#      an existing secret is preserved on rerun, not rotated).
#
# Environment:
#   KEYCLOAK_URL            (required) e.g. https://keycloak.example.com
#   KEYCLOAK_ADMIN_USER     (default admin)
#   KEYCLOAK_ADMIN_PASSWORD (required)
#   REALM                   (required) realm the cluster authenticates against
#   CLIENT_ID               (default project-labeler)
#   ATTRIBUTE               (default project)
#   SECRET_FILE             (required) where the client secret is written
#
# Flags:
#   --create-realm           create REALM if missing (off by default:
#                            production realms already exist)
#   --test-user USER=VALUE   create USER and set the attribute to VALUE;
#                            repeatable. Empty VALUE ("USER=") creates the
#                            user without the attribute. Existing users are
#                            never modified.
set -euo pipefail

usage() { sed -n '2,36p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

CREATE_REALM=0
TEST_USERS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --create-realm) CREATE_REALM=1 ;;
    --test-user)
      [ $# -ge 2 ] || { echo "ERROR: --test-user requires USER=VALUE" >&2; exit 2; }
      shift; TEST_USERS+=("$1") ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

: "${KEYCLOAK_URL:?KEYCLOAK_URL is required}"
: "${KEYCLOAK_ADMIN_PASSWORD:?KEYCLOAK_ADMIN_PASSWORD is required}"
KEYCLOAK_ADMIN_USER="${KEYCLOAK_ADMIN_USER:-admin}"
REALM="${REALM:?REALM is required}"
CLIENT_ID="${CLIENT_ID:-project-labeler}"
ATTRIBUTE="${ATTRIBUTE:-project}"
SECRET_FILE="${SECRET_FILE:?SECRET_FILE is required}"

NAME_RE='^[A-Za-z0-9][A-Za-z0-9._@-]*$'
for v in "REALM:$REALM" "CLIENT_ID:$CLIENT_ID" "ATTRIBUTE:$ATTRIBUTE"; do
  [[ "${v#*:}" =~ $NAME_RE ]] || { echo "ERROR: ${v%%:*} must match $NAME_RE" >&2; exit 2; }
done
for tu in "${TEST_USERS[@]:-}"; do
  [ -n "$tu" ] || continue
  [[ "$tu" == *=* ]] || { echo "ERROR: --test-user expects USER=VALUE, got '$tu'" >&2; exit 2; }
  [[ "${tu%%=*}" =~ $NAME_RE ]] || { echo "ERROR: test user name must match $NAME_RE" >&2; exit 2; }
done

umask 077
WORKDIR="$(mktemp -d)"
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT
BODY="$WORKDIR/body"
AUTH_HEADER="$WORKDIR/auth-header"

enc() { jq -rn --arg s "$1" '$s|@uri'; }

ADMIN_TOKEN=""
kc() { # kc METHOD PATH [JSON_BODY] -> prints HTTP status; body in $BODY
  local method="$1" path="$2" body="${3-}" args status
  # Header file content must be ASCII (curl -H @file transcodes other bytes).
  # The bearer token is read from a mode-600 file (-H @file), never put on
  # curl's command line where other local users could see it in /proc.
  printf 'Authorization: Bearer %s\n' "$ADMIN_TOKEN" > "$AUTH_HEADER"
  args=(-sS -X "$method"
        -H "@${AUTH_HEADER}"
        -H 'Content-Type: application/json'
        -o "$BODY" -w '%{http_code}'
        "${KEYCLOAK_URL%/}${path}")
  [ -n "$body" ] && args+=(-d "$body")
  status="$(curl "${args[@]}")"
  printf '%s' "$status"
}
kcr() { # kc with one re-login retry on 401 (admin token can expire mid-run)
  local status
  status="$(kc "$@")"
  if [ "$status" = "401" ]; then
    admin_login
    status="$(kc "$@")"
  fi
  printf '%s' "$status"
}
die() { echo "ERROR: $1 (HTTP ${2-}?): $(head -c 300 "$BODY" 2>/dev/null)" >&2; exit 1; }

# ---------------------------------------------------------------- 1. token
admin_login() {
  local status
  # printf is a shell builtin: the password reaches curl on stdin, never argv.
  status="$(printf '%s' "$KEYCLOAK_ADMIN_PASSWORD" | curl -sS -X POST \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    -o "$BODY" -w '%{http_code}' \
    -d 'grant_type=password' -d 'client_id=admin-cli' \
    --data-urlencode "username=${KEYCLOAK_ADMIN_USER}" \
    --data-urlencode "password@-" \
    "${KEYCLOAK_URL%/}/realms/master/protocol/openid-connect/token")" || {
      echo "ERROR: cannot reach ${KEYCLOAK_URL}" >&2; exit 1; }
  [ "$status" = "200" ] || die "admin login for '${KEYCLOAK_ADMIN_USER}' failed" "$status"
  ADMIN_TOKEN="$(jq -r '.access_token // empty' "$BODY")"
  [ -n "$ADMIN_TOKEN" ] || { echo "ERROR: admin token response has no access_token" >&2; exit 1; }
}
echo "==> Admin login to master realm as '${KEYCLOAK_ADMIN_USER}'"
admin_login

# ---------------------------------------------------------------- 2. realm
RPATH="/admin/realms/$(enc "$REALM")"
status="$(kcr GET "$RPATH")"
if [ "$status" = "404" ]; then
  if [ "$CREATE_REALM" = "1" ]; then
    echo "==> Creating realm '${REALM}'"
    status="$(kcr POST /admin/realms "{\"realm\":\"$(enc "$REALM")\",\"enabled\":true}")"
    [ "$status" = "201" ] || die "creating realm '${REALM}'" "$status"
  else
    echo "ERROR: realm '${REALM}' does not exist (pass --create-realm to create it)" >&2
    exit 1
  fi
else
  [ "$status" = "200" ] || die "reading realm '${REALM}'" "$status"
  echo "==> Realm '${REALM}' exists"
fi

# ------------------------------------------- 3. user profile (Keycloak 24+)
echo "==> Ensuring attribute '${ATTRIBUTE}' in the realm user profile (admin-only view/edit)"
status="$(kcr GET "$RPATH/users/profile")"
if [ "$status" = "404" ]; then
  echo "WARNING: this Keycloak has no user-profile API (<24); make sure '${ATTRIBUTE}'" \
       "is a managed attribute or enable unmanaged attributes" >&2
else
  [ "$status" = "200" ] || die "reading user profile" "$status"
  if jq -e --arg a "$ATTRIBUTE" '.attributes[]? | select(.name == $a)' "$BODY" >/dev/null; then
    echo "    attribute '${ATTRIBUTE}' already declared"
  else
    profile="$(jq --arg a "$ATTRIBUTE" \
      '.attributes += [{"name":$a, "displayName":$a, "annotations":{},
        "permissions":{"view":["admin"],"edit":["admin"]}, "multivalued":false}]' "$BODY")"
    status="$(kcr PUT "$RPATH/users/profile" "$profile")"
    [ "$status" = "200" ] || die "updating user profile" "$status"
    echo "    attribute '${ATTRIBUTE}' declared (view/edit: admin only)"
  fi
fi

# ----------------------------------------------------------- 4. client
echo "==> Ensuring confidential client '${CLIENT_ID}' (service accounts only)"
CPATH="/admin/realms/$(enc "$REALM")/clients"
status="$(kcr GET "$CPATH?clientId=$(enc "$CLIENT_ID")")"
[ "$status" = "200" ] || die "searching for client '${CLIENT_ID}'" "$status"
CID="$(jq -r --arg c "$CLIENT_ID" '[.[] | select(.clientId == $c)][0].id // empty' "$BODY")"
if [ -z "$CID" ]; then
  status="$(kcr POST "$CPATH" '{"clientId":"'"$CLIENT_ID"'","enabled":true,
    "protocol":"openid-connect","publicClient":false,
    "clientAuthenticatorType":"client-secret","serviceAccountsEnabled":true,
    "standardFlowEnabled":false,"directAccessGrantsEnabled":false}')"
  [ "$status" = "201" ] || die "creating client '${CLIENT_ID}'" "$status"
  status="$(kcr GET "$CPATH?clientId=$(enc "$CLIENT_ID")")"
  [ "$status" = "200" ] || die "re-reading client '${CLIENT_ID}'" "$status"
  CID="$(jq -r --arg c "$CLIENT_ID" '[.[] | select(.clientId == $c)][0].id // empty' "$BODY")"
  [ -n "$CID" ] || { echo "ERROR: client '${CLIENT_ID}' not found after creation" >&2; exit 1; }
  echo "    client created"
else
  # Update the existing client in place (keep every other field). The search
  # result is an array; pick our client out of it first.
  repr="$(jq --arg c "$CLIENT_ID" '[.[] | select(.clientId == $c)][0]
            | .enabled = true | .publicClient = false
            | .serviceAccountsEnabled = true | .standardFlowEnabled = false
            | .directAccessGrantsEnabled = false' "$BODY")"
  status="$(kcr PUT "$CPATH/$CID" "$repr")"
  [ "$status" = "204" ] || die "updating client '${CLIENT_ID}'" "$status"
  echo "    client already present; flags enforced"
fi

# ------------------------------ 4b. kc-admin-api default client scope
# Red Hat build of Keycloak 26.6.8+ and Keycloak 26.8.2+ enforce an Admin REST API audience check (RFC 9700): bearer
# tokens must carry the built-in kc-admin-api client scope, or every admin call
# returns 401. Older Keycloaks have no such scope and need nothing.
echo "==> Assigning 'kc-admin-api' default client scope to '${CLIENT_ID}'"
status="$(kcr GET "/admin/realms/$(enc "$REALM")/client-scopes")"
[ "$status" = "200" ] || die "listing client scopes" "$status"
KASCOPE_ID="$(jq -r '[.[] | select(.name == "kc-admin-api")][0].id // empty' "$BODY")"
if [ -n "$KASCOPE_ID" ]; then
  status="$(kcr PUT "$CPATH/$CID/default-client-scopes/$KASCOPE_ID")"
  [ "$status" = "204" ] || die "assigning kc-admin-api default client scope" "$status"
  echo "    kc-admin-api assigned as default scope"
else
  echo "    no kc-admin-api scope (older Keycloak): nothing to do"
fi

# ------------------------------------------------ 5. secret -> SECRET_FILE
echo "==> Writing client secret to ${SECRET_FILE} (not printed)"
status="$(kcr GET "$CPATH/$CID/client-secret")"
[ "$status" = "200" ] || die "reading client secret" "$status"
SECRET_LEN="$(jq -r '.value // "" | length' "$BODY")"
[ "$SECRET_LEN" -gt 0 ] || { echo "ERROR: client secret is empty" >&2; exit 1; }
mkdir -p "$(dirname "$SECRET_FILE")"
jq -r '.value // empty' "$BODY" > "$SECRET_FILE"
chmod 600 "$SECRET_FILE"

# --------------------------------- 6. service account: only view-users role
echo "==> Assigning realm-management/view-users (and only that) to the service account"
status="$(kcr GET "$CPATH/$CID/service-account-user")"
[ "$status" = "200" ] || die "reading service-account user" "$status"
SA_ID="$(jq -r '.id // empty' "$BODY")"
[ -n "$SA_ID" ] || { echo "ERROR: no service-account user for client '${CLIENT_ID}'" >&2; exit 1; }

status="$(kcr GET "$CPATH?clientId=realm-management")"
[ "$status" = "200" ] || die "searching for realm-management client" "$status"
RM_ID="$(jq -r '[.[] | select(.clientId == "realm-management")][0].id // empty' "$BODY")"
[ -n "$RM_ID" ] || { echo "ERROR: realm-management client not found in realm '${REALM}'" >&2; exit 1; }

status="$(kcr GET "/admin/realms/$(enc "$REALM")/clients/$RM_ID/roles/view-users")"
[ "$status" = "200" ] || die "reading view-users role" "$status"
VU_ROLE="$(jq -c '{id, name}' "$BODY")"

MAP="/admin/realms/$(enc "$REALM")/users/$SA_ID/role-mappings/clients/$RM_ID"
status="$(kcr GET "$MAP")"
[ "$status" = "200" ] || die "reading current role mappings" "$status"
EXTRA="$(jq -c '[.[] | select(.name != "view-users")]' "$BODY")"
if [ "$EXTRA" != "[]" ]; then
  status="$(kcr DELETE "$MAP" "$EXTRA")"
  [ "$status" = "204" ] || die "removing extra roles from the service account" "$status"
  echo "    removed extra role(s): $(jq -r 'map(.name) | join(", ")' <<<"$EXTRA")"
fi
if jq -e '[.[] | select(.name == "view-users")] | length > 0' "$BODY" >/dev/null; then
  echo "    view-users already assigned"
else
  status="$(kcr POST "$MAP" "[$VU_ROLE]")"
  [ "$status" = "204" ] || die "assigning view-users role" "$status"
  echo "    view-users assigned"
fi

# ------------------------------------------------------------ 7. test users
for tu in "${TEST_USERS[@]:-}"; do
  [ -n "$tu" ] || continue
  u="${tu%%=*}"; v="${tu#*=}"
  status="$(kcr GET "$RPATH/users?username=$(enc "$u")&exact=true&briefRepresentation=false")"
  [ "$status" = "200" ] || die "searching for user '$u'" "$status"
  USER_ID="$(jq -r --arg u "$u" '[.[] | select((.username // "") | ascii_downcase == ($u | ascii_downcase))][0].id // empty' "$BODY")"
  if [ -z "$USER_ID" ]; then
    if [ -n "$v" ]; then
      user_json="$(jq -cn --arg u "$u" --arg a "$ATTRIBUTE" --arg v "$v" \
        '{username:$u, enabled:true, attributes:{($a):[$v]}}')"
    else
      user_json="$(jq -cn --arg u "$u" '{username:$u, enabled:true}')"
    fi
    status="$(kcr POST "$RPATH/users" "$user_json")"
    [ "$status" = "201" ] || die "creating user '$u'" "$status"
    if [ -n "$v" ]; then
      echo "==> User '$u' created with ${ATTRIBUTE}='${v}'"
    else
      echo "==> User '$u' created without attribute '${ATTRIBUTE}'"
    fi
  else
    # Never modify an existing user: in a real realm that would rewrite an
    # access-control input for a real person.
    echo "==> User '$u' already exists; left untouched (--test-user only creates users)"
  fi
done

echo "==> Done. Realm '${REALM}' is ready for project-labeler."
