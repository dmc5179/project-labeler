# P2: live test on OpenShift 4.22 with Dev Spaces (2026-12-09/10)

Cluster: a shared OCP 4.22 test cluster with OpenShift AI, Dev Spaces 3.31 and DevWorkspace Operator 1.1
(operator installed in its own namespace, not `openshift-operators`), external OIDC via a Red Hat build of
Keycloak 26.6 realm. Two throwaway test users: `<user1>` (existing Dev Spaces user) and `<user2>` (created for
the first-login test, deleted afterwards). All objects created for the test were removed at the end.
Images: `quay.io/danclark/project-labeler:0.1.0` (batches 2-4), `0.1.1` (retest).

## Results

| # | Test | Result |
|---|---|---|
| 1 | Username format under external OIDC | `che.eclipse.org/username` = the Keycloak `preferred_username`, no prefix (claim mapping `preferred_username`, `NoPrefix`). Matches the defaults. |
| 2 | Namespace template and normalisation | CheCluster template `<username>-devspaces` (the default). Attribute `"Research & Dev"` became `research-dev`; no `name-mismatch` seen. |
| 3 | When Dev Spaces creates the namespace | At the user's **first dashboard login** (`autoProvision: true`), not at workspace creation. Sequence: project request (namespace created by the OpenShift API server for `system:serviceaccount:openshift-devspaces:che`), che adds the selector labels about 0.7 s later, then che adds the username annotation with a separate full UPDATE built from an earlier read. The Dev Spaces operator SA also UPDATEs user namespaces (no change to the guarded fields seen). |
| 4 | `openshift.io/requester` | `system:serviceaccount:openshift-devspaces:che`, not the user, so it can't be matched to the annotated username. |
| 5 | Can users change their own Namespace | No: `patch`/`update` on the Namespace and the Project, and `create projectrequests`, are all denied for a Dev Spaces user. |
| 6 | Existing `project` labels | None on the cluster before the test. |
| 7 | Static mode | Existing Dev Spaces namespace labelled `project=unknown` (source `default`) within 1 s of controller start. Pod runs under `restricted-v2`. |
| 8 | Re-login of an existing user | Dev Spaces made no write to the existing namespace; label kept. |
| 9 | Keycloak mode | Label = normalised attribute (source `keycloak`). Attribute changed in Keycloak: label followed 8 min 39 s later (inside `--resync-period` 10m). |
| 10 | Keycloak returns 401 | Existing label kept, retried with backoff, nothing else changed. Cause: Red Hat build of Keycloak 26.6.8+ needs the `kc-admin-api` client scope on the controller's client (Red Hat solution 7149921); now in the README and `setup-realm.sh`. |
| 11 | Load (scaled down) | 100 namespaces created in 4.9 s; all labelled 0.18 s after the last create (5.1 s from start); 1m CPU, 20 MiB, no errors. Local envtest covers 1,000. |
| 12 | First login with both policies on Deny, v0.1.0 | **FAIL (race).** The controller labelled the new namespace `unknown`/`no-username` 15 ms after che's label write; che's later full UPDATE (from a copy without our label) would have dropped `project`, so `vap-protect-label.yaml` denied it (403). che logged "Can't annotate the namespace due to lack of permissions" and gave up: the namespace never got the username annotation. Bindings removed at once; after a dashboard reload without the Deny binding che added the annotation and the controller set the right value. |
| 13 | First login with both policies on Deny, v0.1.1 | **PASS.** Fix: `--username-grace-period` (30s) plus an UPDATE-only exemption for exactly `openshift-devspaces:che` and the operator SA. Namespace created at login; che's updates 200; the controller's first and only label was the Keycloak value (no `unknown` step), 0.8 s after creation; no 403 from any admission policy across all API servers during and for 10 minutes after the login; no "Can't annotate". |
| 14 | Identity-fields policy on Deny | Forged username annotation denied; Dev Spaces and its operator not affected (test 13). |

Notes:
- After changing a ValidatingAdmissionPolicyBinding, enforcement took up to about 5 s to reach every API server.
- The `project-labeler-admins` group arrives without a prefix on this cluster (groups claim, no prefix).
- On this cluster the operator SA is `system:serviceaccount:<operator-namespace>:devspaces-operator`; the
  policies were patched to that exact username for the test (see README, operator namespace).
