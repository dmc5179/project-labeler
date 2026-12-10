# project-labeler (draft)

A watch-based controller that labels OpenShift Dev Spaces user namespaces with
`project=<value>`.

- **Now:** `--lookup=static` gives every Dev Spaces user namespace `project=unknown`.
- **Next:** `--lookup=keycloak` reads a user attribute (default `project`) from the Keycloak
  realm behind the cluster's external OIDC.

Status: **draft. Unit, envtest and local Keycloak e2e tested; not yet run on a cluster.** Not a Red Hat
product feature. A Dev Spaces RFE for native namespace labels tracks the product-side request.

## How it works

```
Dev Spaces creates bob-devspaces
  labels: app.kubernetes.io/component=workspaces-namespace
  annotations: che.eclipse.org/username=<openshift username>
        │  watch event (cache limited to that label selector)
        ▼
reconcile ─► strip USERNAME_PREFIX ─► lookup (static | Keycloak Admin API)
        ▼
merge patch: labels.project=<normalized value>, annotations.project-labeler/source=<keycloak|default|...>
```

| Situation | Result |
|---|---|
| Attribute found | `project=<normalized value>`; source `keycloak` |
| User or attribute not found, or static mode | `project=unknown`; source `default` |
| Value not usable as a label (for example only symbols) | `project=unknown`; source `invalid-value` |
| Namespace name is not `--namespace-template` rendered for the annotated user (for example a forged annotation) | `project=unknown`; source `name-mismatch`; no lookup |
| Keycloak user disabled, or several users match (duplicate emails) | `project=unknown`; source `default` |
| No username annotation yet, namespace younger than `--username-grace-period` | No label yet; re-checked as soon as Dev Spaces adds the annotation (watch event), or when the grace period runs out |
| No username annotation after `--username-grace-period` (default 30s) | `project=unknown`; source `no-username`; re-checked after `--retry-after` |
| Keycloak unreachable, label already set | **Keeps the existing value**; retried with backoff |
| Keycloak unreachable, no label yet | `project=unknown`; source `lookup-degraded`; retried with backoff |
| Attribute changed in Keycloak | Updated at the next full re-check (`--resync-period`, default 10m) |

**Normalisation:** lowercase; runs of characters outside `[a-z0-9._-]` become `-`; trimmed;
at most 63 characters. For example `"Research & Dev"` becomes `research-dev`.

**Binding the annotation to the namespace:** the controller trusts `che.eclipse.org/username`
only if the namespace name equals `--namespace-template` (default `<username>-devspaces`, the
CheCluster default) rendered for that user, using Dev Spaces' name normalisation. Users cannot
rename namespaces, so editing the annotation cannot borrow another user's value. Set the flag to
the cluster's `spec.devEnvironments.defaultNamespace.template`; templates using `<userid>` are
not supported; an empty template is refused unless `--allow-unbound-username` is set.

Residual risks (from the second security review, `test/results/w5b-fix-review.md`). Both need
the attacker to set the Dev Spaces selector label or username annotation on a namespace, which
`vap-protect-identity-fields.yaml` blocks once it is promoted to `Deny`. Until then they depend on
users being unable to edit Namespace metadata (cluster check below):

- **Name collisions:** usernames that normalise to the same namespace name (`bob.smith` and
  `bob_smith`, accented variants, or long names truncated to 63 characters).
- **Pre-created namespace:** a user who can create `<victim>-devspaces` before the victim's
  first login and label and annotate it.

A further hardening idea that needs the cluster first: compare the server-set
`openshift.io/requester` annotation with the annotated username, if Dev Spaces namespaces carry it.

**Guardrails** (ValidatingAdmissionPolicies, `deploy/base/`):

| Policy | Scope | Mode |
|---|---|---|
| `vap-protect-label.yaml` | Adding, changing or removing `project` on **any** namespace, at create or update, except by the controller SA, the two exact Dev Spaces identities on update only (see the first-login race below), or group `project-labeler-admins` | Deny |
| `vap-protect-identity-fields.yaml` | Creating Dev Spaces namespaces, or changing their selector label or username annotation, except by `system:serviceaccount:openshift-devspaces:*`, the operator SA `system:serviceaccount:openshift-operators:devspaces-operator`, or group `project-labeler-admins` | Warn + Audit until the Dev Spaces identity is verified |
| `vap-audit-missing-label.yaml` | Dev Spaces namespace without `project` | Warn + Audit |

**Dev Spaces first-login race:** seconds after creating a user namespace, Dev Spaces (che) adds the
`che.eclipse.org/username` annotation with a full UPDATE built from a copy read *before*
project-labeler set the `project` label — a stale PUT that would silently drop the label. The label
VAP therefore exempts exactly that UPDATE by the two identities observed writing the annotation: the
`che` ServiceAccount in `openshift-devspaces` (the only one the audit log showed sending the stale
PUT) and the operator's ServiceAccount — never by ServiceAccount name alone, since any user can
create a ServiceAccount. CREATE is not exempt: che never needs to create a namespace with `project`
already set. `--username-grace-period` (default 30s) keeps the controller from writing a
`no-username` fallback label inside that window, and the watch event for the annotation then
relabels the namespace at once.

**Grace period trade-off:** during `--username-grace-period` a new Dev Spaces namespace has **no
`project` label at all**. Anything consuming the label (NetworkPolicy, EgressIP, ...) must treat a
missing label the same as `project=unknown` — that is the decided posture (no restrictive
NetworkPolicy for `project=unknown`; see the open-items list). `vap-audit-missing-label` warnings
during a namespace's first seconds are expected, not a fault. The wait is visible in metrics as
`project_labeler_reconcile_total{outcome="waiting_for_username"}`.

## Why a controller (and not an admission webhook or policy)

- **MutatingAdmissionPolicy** is Technology Preview in OpenShift 4.22. It's enabled only through the
  `TechPreviewNoUpgrade` feature set, which can't be undone and blocks minor upgrades.
- **ValidatingAdmissionPolicy** can't mutate, so it can only guard the label (see Guardrails).
- **A mutating webhook** adds a moving part to the API request path. Namespace labelling isn't
  latency-critical, so reacting to watch events is enough, and the controller uses only GA APIs.
- **Where the attribute comes from:** with external OIDC on OpenShift 4.22 there are no User or Group
  objects on the cluster to read. The controller reads the attribute from the Keycloak Admin REST
  API instead. It gets a client-credentials token for a dedicated confidential client whose service
  account has only the realm-management `view-users` role. The client secret is read only from the
  environment, never from a flag (`cmd/main.go`).

## Layout

```
cmd/main.go                          flags, manager, cache limited to the selector, leader election, metrics and probes
internal/controller/                 reconciler and tests
internal/lookup/                     Lookup interface, Static, Keycloak Admin API client and tests
internal/labelvalue/                 label value normalisation and tests
deploy/base/                         namespace, RBAC, Deployment (static mode), VAP guardrail
deploy/keycloak/                     overlay: --lookup=keycloak, ConfigMap, Secret reference
Containerfile                        UBI 9 go-toolset 1.27 build, ubi-minimal runtime
```

## Build and deploy

`deploy/base/deployment.yaml` uses the public image `quay.io/danclark/project-labeler:0.1.1`, pinned
by digest. To build your own (for example for a disconnected cluster's registry):

```bash
go test ./...
podman build -t <registry>/project-labeler:0.1.0 . && podman push <registry>/project-labeler:0.1.0
# optional: set your image in deploy/base/deployment.yaml, then:
oc apply -k deploy/base          # project=unknown mode
# later:
oc -n project-labeler create secret generic project-labeler-keycloak --from-literal=KEYCLOAK_CLIENT_SECRET=<secret>
oc apply -k deploy/keycloak
```

Use `--dry-run` first to log intended changes without patching.

**Dev Spaces operator in another namespace:** both VAPs pin the operator's ServiceAccount to
`system:serviceaccount:openshift-operators:devspaces-operator`. If the operator is installed in a
namespace other than `openshift-operators`, change that username in **both**
`vap-protect-label.yaml` and `vap-protect-identity-fields.yaml` — otherwise the operator's stale
first-login PUT is denied and new namespaces sit unlabelled until manual intervention. A kustomize
overlay can patch both (here `<ns>` is the operator's namespace):

```yaml
# kustomization.yaml
patches:
  - target: { kind: ValidatingAdmissionPolicy, name: project-label-owned-by-controller }
    patch: |-
      - op: replace
        path: /spec/matchConditions/1/expression
        value: >-
          !(request.operation == 'UPDATE' && (request.userInfo.username ==
          'system:serviceaccount:openshift-devspaces:che' || request.userInfo.username ==
          'system:serviceaccount:<ns>:devspaces-operator'))
  - target: { kind: ValidatingAdmissionPolicy, name: project-labeler-identity-fields }
    patch: |-
      - op: replace
        path: /spec/matchConditions/0/expression
        value: >-
          !request.userInfo.username.startsWith('system:serviceaccount:openshift-devspaces:') &&
          request.userInfo.username != 'system:serviceaccount:<ns>:devspaces-operator' &&
          !('project-labeler-admins' in request.userInfo.groups)
```

## Keycloak setup (for `--lookup=keycloak`)

1. In the realm the cluster uses for external OIDC, create a confidential client `project-labeler`:
   - Client authentication: On
   - Service accounts roles: On
   - Standard flow: Off
   - Client scopes: add the built-in `kc-admin-api` scope as a **Default** scope.
     Red Hat build of Keycloak 26.6.8+ and upstream Keycloak 26.8.2+ reject every Admin REST API
     call whose token lacks it (audience check per RFC 9700): the controller logs
     `keycloak user search: HTTP 401` and keeps `project=unknown`. The upgrade adds the scope only
     to `admin-cli` and `admin-console`, so existing custom clients need it added by hand
     (Red Hat solution 7149921). Older versions don't have this scope.
2. Under Service account roles, assign only `realm-management` → `view-users`.
3. Make sure the `project` attribute is returned by the Admin API. On Keycloak 24+ with
   User Profile, declare `project` in the realm's user profile, or enable unmanaged attributes.
   Restrict who can edit it: it becomes an access-control input.
4. Set `KEYCLOAK_MATCH_FIELD` and `USERNAME_PREFIX` to match `authentication.config/cluster`
   `spec.oidcProviders[0].claimMappings.username`. Examples:
   - claim `preferred_username` with no prefix → `username` and `""`
   - claim `email` with prefix `oidc:` → `email` and `oidc:`

### Keycloak setup script

`deploy/keycloak/setup-realm.sh` does all of the above through the Admin REST API
(`curl` + `jq`; no `kcadm`). It is idempotent — safe to rerun; an existing
client secret is preserved, not rotated.

```console
$ KEYCLOAK_URL=https://keycloak.example.com \
  KEYCLOAK_ADMIN_USER=admin KEYCLOAK_ADMIN_PASSWORD=... \
  REALM=myrealm CLIENT_ID=project-labeler ATTRIBUTE=project \
  SECRET_FILE="$HOME/.config/project-labeler/client-secret" \
  deploy/keycloak/setup-realm.sh --test-user bob=PROJECT-42
```

What it does:

1. Gets an admin token from the master realm (`admin-cli`, password grant).
2. Declares `ATTRIBUTE` in the realm's user profile (Keycloak 24+), with
   view/edit permissions for admins only.
3. Creates (or updates in place) the confidential client `CLIENT_ID` with
   service accounts enabled and standard flow / direct access grants off, and
   assigns the built-in `kc-admin-api` client scope as a **default** scope —
   required by the Admin REST API audience check in Red Hat build of Keycloak
   26.6.8+ and upstream Keycloak 26.8.2+ (a no-op on older versions, which do
   not have the scope).
4. Assigns only the `realm-management` → `view-users` role to the client's
   service-account user, removing any other realm-management role.
5. Writes the client secret to `SECRET_FILE` (mode 600; the secret is never
   printed).

Flags: `--create-realm` creates `REALM` if missing (off by default — production
realms already exist); `--test-user USER=VALUE` creates the user and sets the
attribute (repeatable). An empty value, `USER=`, creates the user *without* the
attribute; an existing user's attributes are never cleared. `--help` prints the
usage text.

`test/e2e/keycloak.sh` uses this script against a throwaway Keycloak in podman
and runs the e2e test (`go test -tags e2e ./test/e2e`) that exercises the real
lookup code, including the least-privilege check (`view-users` must not be able
to list clients).

## Working assumption: the username format (not yet verified)

Until it can be checked on a cluster, assume the following:

- `authentication.config/cluster` maps `claimMappings.username.claim: preferred_username` with
  `prefixPolicy: NoPrefix`.
- Dev Spaces writes the resulting OpenShift username unchanged into `che.eclipse.org/username`.
  For example Keycloak user `bob` gives `che.eclipse.org/username: bob`.
- Therefore the defaults are `KEYCLOAK_MATCH_FIELD=username` and `USERNAME_PREFIX=""`.

If the cluster turns out to use a prefix (for example `oidc:bob`) or the email claim, change those
two settings only; no code change is needed.

## Open items to test on a cluster

- [ ] Verify the username assumption above:
      `oc get ns -l app.kubernetes.io/component=workspaces-namespace -o jsonpath='{range .items[*]}{.metadata.annotations.che\.eclipse\.org/username}{"\n"}{end}'`
      and compare with `oc whoami` for the same user.
- [ ] Confirm Dev Spaces sets the selector label and username annotation when it creates the
      namespace, or soon after. The controller handles both cases.
- [ ] Confirm Dev Spaces never rewrites namespace labels in a way the VAP would deny.
      If it does, logins break; test before using `Deny`.
- [ ] Load test: 1,000 namespaces, resync every 10m, two workers, against Keycloak.
- [ ] Verify the namespace template and normalisation: `oc get checluster -A -o jsonpath='{..defaultNamespace.template}'`,
      and that no namespace gets source `name-mismatch` unexpectedly.
- [ ] Verify which identity Dev Spaces uses to create and annotate user namespaces (audit log),
      then promote `vap-protect-identity-fields.yaml` to `Deny`.
- [ ] Verify whether Dev Spaces users can update their own Namespace object at all
      (`oc auth can-i patch namespace/<ns> --as <user>`), including namespaces they self-provision
      with `oc new-project` (`oc auth can-i patch namespace/<own-project> --as <user>`). The security
      review rated the forged-annotation attack critical if they can.
- [ ] Inspect `openshift.io/requester` on Dev Spaces namespaces: if it is the user, consider
      requiring it to match the annotated username.
- [ ] Before `Deny` on `vap-protect-label.yaml`: check nothing else manages a `project` label
      (`oc get ns -l project`), and whether the `project-labeler-admins` group arrives with a prefix.
- [x] Decided 2026-12-03: no restrictive NetworkPolicy for `project=unknown` namespaces.
- [~] Partial run 2026-12-05 on an OCP 4.22 demo cluster (no Dev Spaces), `test/results/p1-cluster-readonly.md`:
      username claim `preferred_username`/NoPrefix and groups unprefixed (matches the defaults); no namespace
      has a `project` label; OIDC users cannot self-provision or patch Namespaces, and the Project API rejects
      label/annotation changes. Repeat on the target cluster; the Dev Spaces items above stay open.
