# P1: read-only cluster checks (partial: no Dev Spaces on this cluster)

Date: 2026-12-05. Cluster: a shared OCP 4.22 demo cluster (with OpenShift AI, external OIDC via a Keycloak
realm). Run as `system:admin`. Only reads, `oc auth can-i` with impersonation, and two
server-side dry-run patches on a test namespace we own (not saved; checked afterwards).

## Results

| Check | Result | Effect on project-labeler |
|---|---|---|
| Dev Spaces present | **No**: no `checluster` CRD, no namespaces labelled `app.kubernetes.io/component=workspaces-namespace` | The Dev Spaces checks below remain open |
| Username claim mapping | `claim: preferred_username`, `prefixPolicy: NoPrefix` | Matches the README assumption: `KEYCLOAK_MATCH_FIELD=username`, `USERNAME_PREFIX=""` (still to confirm against `che.eclipse.org/username` on a Dev Spaces cluster) |
| Groups claim mapping | `claim: groups`, no prefix | The `project-labeler-admins` group arrives without a prefix, as the VAPs expect |
| Existing `project` label on any namespace | None (`oc get ns -l project` is empty) | No conflict for `vap-protect-label.yaml` in Deny |
| Self-provisioning | ClusterRoleBinding `self-provisioners` grants `self-provisioner` only to group `system:authenticated:oauth`. A plain OIDC user (`--as-group system:authenticated`) cannot create `projectrequests` or `namespaces` | With direct external OIDC, users get no `system:authenticated:oauth` group, so they **cannot pre-create** `<victim>-devspaces` (README residual risk "pre-created namespace") on default RBAC |
| User with `edit` in a namespace (`<user>` in `<namespace>`) | `get namespace/<namespace>` yes; `patch`/`update` namespace and project: no | Cannot edit Namespace metadata |
| Default `admin` ClusterRole | `namespaces`: get/list/watch only. `projects`: get/delete/patch/update | See next row |
| Changing labels or annotations through the Project API (dry run as cluster-admin) | Rejected: `metadata.labels[project]: ... field is immutable, try updating the namespace`; same for annotation `che.eclipse.org/username` | Project `patch` in the admin role is **not** a path to forge the label or username annotation |
| Who can patch/update Namespaces cluster-wide (non-system subjects) | Only cluster-admin bindings (one named admin user and `system:admin`) | No ordinary user path on this cluster |
| `openshift.io/requester` | Absent on all 103 namespaces (none were created by self-provisioning) | Hardening idea untested; needs Dev Spaces namespaces |

## Conclusion

On default OCP 4.22 RBAC with direct external OIDC, ordinary users can neither edit Namespace labels
and annotations (Namespace or Project API) nor self-provision namespaces. The forged-annotation and
pre-created-namespace attacks from the security reviews need extra RBAC that this cluster doesn't
grant. Re-check on the target cluster, because custom ClusterRoles or a self-provisioner binding to
`system:authenticated` would change this.

## Still open (needs a cluster with Dev Spaces)

- `che.eclipse.org/username` value versus `oc whoami` for the same user.
- `spec.devEnvironments.defaultNamespace.template` and no unexpected `name-mismatch`.
- Which identity creates and annotates Dev Spaces namespaces (audit log), before `vap-protect-identity-fields.yaml` goes to Deny.
- Whether Dev Spaces grants users any rights on their own Namespace object.
- `openshift.io/requester` on Dev Spaces namespaces.
