# W5 adversarial security review — project-labeler

Date: 2026-12-03. Reviewer: adversarial review worker.
Method: full read of every in-scope file (`cmd/main.go`, `internal/controller/namespace_controller.go`,
`internal/lookup/keycloak.go`, `internal/labelvalue/normalize.go`, `internal/lookup/lookup.go`,
`deploy/base/*`, `deploy/keycloak/*`, `Containerfile`, `README.md`), plus `.gitignore` and
`test/e2e/*` and `test/results/*` where secret handling is in scope. No cluster available, so
runtime behavior is reasoned from code, not measured; unverified assumptions are listed at the end.
README claims were not trusted; each was checked against the code (mismatches noted inline).

Threat model: the `project` label feeds network-policy/egress decisions. An attacker is any
authenticated cluster user, in particular a Dev Spaces workspace user who is project-admin of their
own workspace namespace. A wrong label means inheriting another project's egress class (or giving an
attacker-chosen class), so every path that influences the label is treated as a security boundary.

## Findings table

| ID | Severity | File:line | Finding |
|---|---|---|---|
| F-01 | critical | internal/controller/namespace_controller.go:83 | Controller blindly trusts the user-editable `che.eclipse.org/username` annotation |
| F-02 | high | deploy/base/vap-protect-label.yaml:16-21 | VAP covers UPDATE only and its objectSelector matches the attacker-controlled new object → CREATE/selector-strip bypasses |
| F-03 | medium | internal/controller/namespace_controller.go:111-119 | Fail-open `project=unknown` on lookup error; users can also self-select `unknown` |
| F-04 | medium | internal/lookup/keycloak.go:111-124 | Case-insensitive matching collapses distinct identities; first EqualFold match wins |
| F-05 | medium | internal/lookup/keycloak.go:93-97,111-124 | Disabled Keycloak users still resolve to their attribute |
| F-06 | medium | deploy/keycloak/setup-realm.sh:143-156 | Admin-only attribute editing is assumed, not enforced outside Keycloak 24+ user profile |
| F-07 | medium | deploy/keycloak/setup-realm.sh:268-275 | `--test-user USER=VALUE` silently overwrites the attribute of an existing real user |
| F-08 | medium | cmd/main.go:45 + internal/controller/namespace_controller.go:162 | User-driven annotation churn amplifies into Keycloak lookups and starves 2 workers |
| F-09 | medium | deploy/keycloak/setup-realm.sh:230-238 | Role prune covers only realm-management client roles; other mappings survive |
| F-10 | low | deploy/keycloak/setup-realm.sh:84-91,107-113 | Admin password and bearer token visible in curl argv (/proc cmdline) |
| F-11 | low | deploy/keycloak/setup-realm.sh:205-212 | Client secret preserved on rerun; no rotation path |
| F-12 | low | README.md:96 + .gitignore | `SECRET_FILE=./client-secret` example is not gitignored |
| F-13 | low | internal/lookup/keycloak.go:52-61,87 | `KEYCLOAK_URL` scheme not validated; `http://` sends the secret in cleartext |
| F-14 | low | deploy/base/vap-protect-label.yaml:22-26 | No break-glass exception; exception string coupled to SA name |
| F-15 | low | cmd/main.go:47 + deploy/base/deployment.yaml:33-35 | Unauthenticated metrics endpoint, no NetworkPolicy in deploy manifests |
| F-16 | info | internal/lookup/keycloak.go:119-123 | Multivalued attribute silently reduced to first value |
| F-17 | info | deploy/base/vap-protect-label.yaml:22-26 + deploy/base/rbac.yaml:20-22 | Controller-SA metadata changes are unrestricted; blast radius of a compromised controller |
| F-18 | info | internal/labelvalue/normalize.go:18-42 | Normalized-value collisions; `unknown` class conflatable |
| F-19 | info | Containerfile:11 + deploy/base/deployment.yaml:26 | Unpinned runtime base image / placeholder image ref |

## Detailed findings

### F-01 (critical) — Controller blindly trusts the user-editable username annotation
`internal/controller/namespace_controller.go:83`:
`username := strings.TrimPrefix(ns.Annotations[r.UsernameAnnotation], r.UsernamePrefix)` — the
annotation is the only identity input; there is no cross-check against the namespace creator, Dev
Spaces ownership, or any server-asserted field. `deploy/base/vap-protect-label.yaml:22-26` protects
only the `project` label, not the annotation, so any principal who can update namespace metadata may
edit it freely.

Exploit: a Dev Spaces workspace user is admin of their own workspace namespace and can run
`oc annotate ns <my-ns> che.eclipse.org/username=<victim> --overwrite`. At the next reconcile
(watch event or ≤10 min resync, `cmd/main.go:43`) the controller looks up the victim, and patches
`project=<victim's attribute>` (`namespace_controller.go:139-146`). The VAP allows it because
`request.userInfo.username` is the controller ServiceAccount
(`vap-protect-label.yaml:25`). The namespace now carries the victim's project value and inherits the
victim's egress policy. The inverse also works: setting any nonexistent username yields
`project=unknown`, letting a user migrate between egress classes at will.

Fix: stop treating the annotation as authoritative on its own. Concretely: (a) extend the VAP so
that non-controller principals may not CREATE or UPDATE a namespace carrying the selector label with
a `che.eclipse.org/username` that differs from a trusted value (e.g. the `openshift.io/creator`
annotation set by the project-request path, or omit the annotation at CREATE and require the
controller to set it from the creator); (b) in the controller, refuse to label when the annotation
disagrees with the creator signal, and label `unknown` only with source `no-username`. Also extend
`deploy/base/vap-audit-missing-label.yaml:22-25` to warn on user-set username annotations.

### F-02 (high) — VAP is UPDATE-only and its objectSelector matches the attacker-controlled new object
`deploy/base/vap-protect-label.yaml:16-21`: operations `["UPDATE"]`, objectSelector matching
`app.kubernetes.io/component=workspaces-namespace`. Gaps, each independently exploitable:

1. **CREATE bypass**: a namespace created with the selector label and a preset
   `project=<anything>` is not matched (no CREATE operation). The controller overwrites it at the
   first reconcile, but until then — and indefinitely if the controller is down or the namespace's
   annotation makes the controller settle on the same value — the forged label is live for
   policy readers. DELETE+recreate reproduces this at will.
2. **Server-side apply**: apply-create is a CREATE (uncovered); apply-update is an UPDATE
   (covered). Not a gap on its own, but the CREATE path above applies to `oc apply --server-side`.
3. **Selector-strip bypass**: objectSelector for UPDATE is matched against the new (attacker
   controlled) object. A single UPDATE that removes the selector label and sets
   `project=<anything>` skips the policy entirely. If the target K8s version matches the old
   object instead, two sequential UPDATEs (strip label; then change label) achieve the same. After
   the strip, the controller is blind to the namespace: the cache is label-selected
   (`cmd/main.go:103-107`) and the event predicate filters on the new object's labels
   (`namespace_controller.go:156-158`), so the forged label persists indefinitely. Re-adding the
   selector label later re-enrolls the namespace and then relabels per the (forged) annotation,
   but the arbitrary-value window already happened.
4. **Subresources**: `matchConstraints` lists only `namespaces`
   (`vap-protect-label.yaml:13-17`), so `namespaces/status` and `namespaces/finalize` are
   unmatched. Verified not exploitable for labels: status updates are restricted to `.status` and
   finalize to `spec.finalizers`, neither touches `metadata.labels`.
5. **Label removal**: plain UPDATE removing `project` is correctly denied by the old!=new
   comparison — unless combined with 3.

Fix: add `"CREATE"` to operations; add a rule that at CREATE only the controller SA (or nobody) may
set the `project` label; make the policy match on *old or new* object carrying the selector label
(matchConditions on both `oldObject`/`object` labels) so a same-update strip cannot escape; and
consider denying removal of the selector label while `project` is set by non-controller principals.

### F-03 (medium) — Fail-open `project=unknown` on lookup error; `unknown` is user-selectable
`internal/controller/namespace_controller.go:111-119`: on any non-NotFound lookup error for a
namespace that has no label yet, the controller immediately applies `DefaultValue` with source
`lookup-degraded` and retries. During a Keycloak outage, every newly created workspace gets
`project=unknown` even though the user has a valid project attribute — i.e. an availability failure
silently degrades the security classification. Compounding it, `unknown` is reachable by attacker
choice: blanking or removing the username annotation (allowed; see F-01) or naming a nonexistent
user both produce `unknown` (`namespace_controller.go:90-93`, `lookup/keycloak.go:121-125`).
Whether this is exploitable depends entirely on the egress policy attached to `unknown`; if
`unknown` has any non-deny allowance, users can self-select into it.

Fix: decide the fail-state deliberately: either leave unlabelled + alert (so policy can treat
"no label" as most restrictive), or document/enforce that `unknown` maps to the most restrictive
egress class. The `lookup-degraded` metric (`namespace_controller.go:32,118`) already exists — add
an alert on it.

### F-04 (medium) — Case-insensitive matching collapses distinct identities; first match wins
`internal/lookup/keycloak.go:111-124`: candidates are filtered with
`strings.EqualFold(candidate, username)` and the **first** EqualFold match wins, with no ambiguity
check. Two Keycloak users whose usernames differ only by case (possible via partial import or LDAP
federation even though the normal duplicate check is case-insensitive) make the winner depend on
response order. Similarly, distinct OpenShift usernames that differ only in case (`Bob` vs `BOB`)
both EqualFold-match one Keycloak user and collapse to the same project value. Unicode fold edges
(e.g. KELVIN SIGN U+212A folding with `k`) belong to the same class; creating such users requires
realm admin, so likelihood is low but the failure is silent.

Exploit: in a federated realm containing `Alice` and `alice` where the attacker controls `alice` and
Keycloak returns it first, a namespace annotated `Alice` is labelled with the attacker's project.

Fix: prefer a byte-exact comparison; use EqualFold only when exactly one candidate matches, treat
multiple matches as an error (not NotFound), and log/alert on the ambiguity. The email match field
(`keycloak.go:113-114`) has the same first-match issue when duplicate emails exist.

### F-05 (medium) — Disabled Keycloak users still resolve
`internal/lookup/keycloak.go:93-97` defines `kcUser` without `enabled`, and the match loop
(`111-124`) never considers account state. The Admin API returns disabled users, so an offboarded or
administratively disabled account still yields its `project` attribute and its egress class keeps
being (re)applied at every resync. If disabling a user is the incident response for a compromised
account, namespaces annotated with that username keep the class indefinitely.

Fix: add `Enabled bool \`json:"enabled"\`` to `kcUser` and treat `!Enabled` as `ErrNotFound` (or a
distinct source value so policy can react).

### F-06 (medium) — Admin-only attribute editing is assumed, not enforced everywhere
The security of the whole chain rests on users being unable to edit their own `project` attribute.
`deploy/keycloak/setup-realm.sh:147-156` declares it in the Keycloak 24+ user profile with
`view/edit: admin` — good — but on older realms the script only prints a warning
(`setup-realm.sh:142-144`) and the controller (`keycloak.go:100-126`) has no way to detect that the
attribute is user-editable (e.g. unmanaged attributes enabled, or the attribute added to the account
console scope). A user who can set their own attribute self-assigns any egress class — same end
state as F-01 without needing the annotation.

Fix: make it a hard deployment prerequisite: extend the setup script to fail (not warn) when the
attribute cannot be declared admin-only, add an e2e check that a user-scoped token cannot write the
attribute, and state the requirement in README (currently implicit at README.md:78-80).

### F-07 (medium) — `--test-user USER=VALUE` overwrites existing users
`deploy/keycloak/setup-realm.sh:268-275`: when the named user already exists and a value is given,
the script PUTs the attribute onto that user with no confirmation. Run against the production realm
(there is no realm guard beyond the name regex at `63-66`), `--test-user bob=OTHER-PROJECT`
silently rewrites a real user's attribute; the controller then relabels all of that user's
namespaces at the next resync. The script is otherwise careful (it refuses to clear attributes when
VALUE is empty, `276-278`).

Fix: refuse to modify an existing user unless an explicit `--force` flag is passed, or restrict
`--test-user` to names carrying a reserved prefix.

### F-08 (medium) — Reconcile amplification and worker starvation
`cmd/main.go:45` (default 2 workers) and `internal/controller/namespace_controller.go:162`
(`MaxConcurrentReconciles`); each reconcile with a username performs a Keycloak search with a 10 s
HTTP timeout (`keycloak.go:68-70`), doubled to ~20 s when a 401 triggers the single retry
(`keycloak.go:153-156`). Nothing rate-limits reconciles per namespace: a user can churn their
namespace's annotation (or any namespace metadata) in a loop and generate a Keycloak lookup per
event. With 2 workers × 10 s, steady-state throughput is ~12 reconciles/min; one malicious user can
occupy both workers indefinitely, delaying labelling cluster-wide, and the SA credential performs
the lookup amplification against Keycloak. The workqueue deduplicates per key but not across keys.

Fix: increase `--workers` for realistic scale (README already lists a 1000-namespace load test as
open, README.md:148); add a per-namespace minimum requeue interval; trigger Keycloak lookups only
when the username annotation or selector actually changed (compare old/new in a predicate); consider
a circuit breaker that pauses lookups when Keycloak error rate is high.

### F-09 (medium) — Role prune covers only realm-management client roles
`deploy/keycloak/setup-realm.sh:230-238`: the "only view-users" enforcement reads and prunes
`/users/$SA_ID/role-mappings/clients/$RM_ID` — the realm-management *client* role mapping only.
Realm-level roles (`/users/$ID/role-mappings/realm`) and role mappings from any other client are
neither inspected nor removed, so a service account that previously received e.g. a realm-level
`manage-users` or another client's roles keeps them while the script reports "removed extra
role(s)". README.md:110-111 claims "assigns only ... view-users, removing any other realm-management
role" — narrower than the README sentence implies.

Fix: also GET and prune `role-mappings/realm` and every `role-mappings/clients/<other>`, or at
minimum fetch them and fail loudly if non-empty so an operator must clean up manually.

### F-10 (low) — Admin password and bearer token in curl argv
`deploy/keycloak/setup-realm.sh:107-113` passes the admin password as
`--data-urlencode "password=${KEYCLOAK_ADMIN_PASSWORD}"`, and `kc()` (`84-91`) passes
`-H "Authorization: Bearer ${ADMIN_TOKEN}"`; both are visible in `/proc/<pid>/cmdline` to other
local users for the duration of each request. The generated client secret itself never appears on a
command line (only written to the file, `205-212`) — good. Impact is limited on a single-admin
workstation but real on shared CI runners or admin bastions where process lists are readable.

Fix: feed the password from a file (`--data-urlencode "password@$WORKDIR/pw"` with mode-600 file),
and pass the Authorization header via `--header @file` or curl config (`-K`) so neither lands in argv.

### F-11 (low) — Client secret preserved on rerun; no rotation path
`deploy/keycloak/setup-realm.sh:205-212` reads and rewrites the existing secret without rotating
(the doc comment at `18-19` says so deliberately), and `test/e2e/keycloak.sh:91-96` asserts the
no-rotation behavior. A leaked secret therefore stays valid until someone manually rotates in the
Keycloak UI — nothing in the repo documents or automates that.

Fix: add a `--rotate` flag (POST to the reset-secret endpoint) and a README rotation runbook.

### F-12 (low) — README secret-file example is not gitignored
`README.md:96` shows `SECRET_FILE=./client-secret` (repo root). `.gitignore` covers only `/bin/`,
`*.test`, `cover.out`, `/test/e2e/.work/` — a follow-along reader creates a mode-600 but
untracked-yet-committable secret file in the repo. The e2e path (`test/e2e/keycloak.sh:15`) correctly
uses the ignored `test/e2e/.work/` directory.

Fix: add `client-secret*` (or `*.secret`) to `.gitignore` and/or default the example into an ignored
path; note that Jira/git hygiene in this workspace treats committed secrets as a hard failure.

### F-13 (low) — `KEYCLOAK_URL` scheme not validated
`internal/lookup/keycloak.go:52-61` validates presence but not the scheme; the transport
(`72-87`) happily serves `http://`. A misconfigured `KEYCLOAK_URL=http://...`
(`cmd/main.go:52`, `deploy/keycloak/keycloak-config.yaml:8`) sends the client secret in the token
POST body and every lookup over cleartext, with no error or warning anywhere.

Fix: reject non-`https` base URLs unless an explicit `--allow-insecure-keycloak-url` flag is set;
log the resolved scheme at startup.

### F-14 (low) — VAP has no break-glass exception and is name-coupled to the SA
`deploy/base/vap-protect-label.yaml:22-26`: the only exception is the exact string
`system:serviceaccount:project-labeler:project-labeler`. (a) Cluster-admins are equally denied —
correcting a wrong label in an incident requires disabling the policy, which is audit-visible but
operationally clumsy; the file's own comment (`4-5`) says to "add break-glass identities" but the
expression implements none. (b) Any rename of the namespace or SA (kustomize `namePrefix`, HA
second SA) silently breaks the match and every controller patch is then denied — a fail-closed
availability bug that surfaces as reconciler errors only.

Fix: implement an exception list via `matchConditions` (e.g. username in a ConfigMap-backed list or
a group check), and add a startup/e2e check that the controller can actually patch a canary
namespace.

### F-15 (low) — Unauthenticated metrics endpoint, no NetworkPolicy
`cmd/main.go:47` binds metrics on `:8080` with controller-runtime's default (no authn/authz);
`deploy/base/deployment.yaml:33-35` exposes the port, and no NetworkPolicy exists anywhere in
`deploy/` (see `deploy/base/kustomization.yaml:4-7`). The payload is only the outcome counters
(`namespace_controller.go:35-40`) — no secrets — but any in-cluster principal can scrape them and
infer namespace activity, and the pod's egress (to the API server and Keycloak) is unrestricted,
which is notable for a controller whose purpose is to feed egress policy.

Fix: ship a default-deny NetworkPolicy with an allow for the API server/Keycloak and metrics
scrape from the monitoring namespace; or require auth on the metrics endpoint.

### F-16 (info) — Multivalued attribute silently reduced to first value
`internal/lookup/keycloak.go:119-123` reads only `vals[0]`. For the managed attribute this is
pinned by `"multivalued":false` (`setup-realm.sh:152`), but unmanaged/legacy attributes can hold
multiple values and the second value is ignored without notice. Fix: log or reject `len(vals) > 1`
unless the attribute is declared single-valued.

### F-17 (info) — Controller-SA metadata changes are unrestricted
`deploy/base/vap-protect-label.yaml:22-26` allows *any* change by the controller SA (the
`request.userInfo.username` disjunct short-circuits everything), and RBAC grants patch on all
namespaces cluster-wide (`deploy/base/rbac.yaml:20-22` — irreducible, since RBAC cannot narrow by
label). A compromised or buggy controller can modify any label/annotation on any namespace. Fix:
add a second validation that, when the writer is the controller SA, requires that everything except
`spec`/`status` and the two managed keys (`project`, `project-labeler/source`) is unchanged between
oldObject and object. This bounds the blast radius to exactly what the controller is supposed to do.

### F-18 (info) — Normalized-value collisions; `unknown` conflatable
`internal/labelvalue/normalize.go:18-42` lowercases, collapses runs of disallowed characters and
truncates, so distinct attribute values (`"Research & Dev"`, `"research/dev"`) collapse to the same
label — acceptable for its purpose, but two projects sharing a normalized value share an egress
class silently. Additionally any user whose attribute normalizes to the `DefaultValue` is
indistinguishable from the fallback class (ties into F-03). Fix: have the setup script warn when
two test/known values collide, and forbid a normalized value equal to `DefaultValue`.

### F-19 (info) — Unpinned runtime image
`Containerfile:11` uses `ubi9/ubi-minimal:latest` (builder is pinned to `ubi9/go-toolset:1.27`) and
`deploy/base/deployment.yaml:26` ships a placeholder `quay.io/example/...:0.1.0`. For a disconnected
deployment this means the image must be mirrored anyway; pin the runtime tag (and digest) to keep
the build reproducible and supply-chain auditable.

## Answers to the review questions

1. **Can a user get a namespace labelled with a value that is not theirs? Yes — F-01 (direct),
   F-02 (bypasses).** The annotation path (F-01) needs only namespace-metadata update rights and
   works with the VAP fully active. The VAP's UPDATE-only scope plus new-object objectSelector
   (F-02) additionally allows arbitrary label values at CREATE or after a selector-label strip, and
   the controller loses sight of such namespaces (`cmd/main.go:103-107`,
   `namespace_controller.go:156-158`). `request.userInfo.username` in the VAP
   (`vap-protect-label.yaml:25`) is server-asserted and not spoofable. Subresource updates
   (`namespaces/status`, `namespaces/finalize`) are unmatched by the VAP but cannot carry label
   changes, so they are not a bypass. `failurePolicy: Fail` on both VAPs
   (`vap-protect-label.yaml:11`, `vap-audit-missing-label.yaml:12`) is correct (fail-closed).
2. **Keycloak lookup — F-04 (case folding/first-match), F-05 (disabled users), F-13 (scheme),
   F-16 (multivalue).** `exact=true` plus the local `EqualFold` check
   (`keycloak.go:136,116`) prevents partial-match mislabelling; token handling is single-flight
   under a mutex with 30 s early refresh and one 401 retry (`keycloak.go:153-156,170-220`); the
   username is percent-encoded via `url.Values.Encode` and the realm via `url.PathEscape`
   (`keycloak.go:134-138,177-181`) — no request smuggling; both response bodies are capped at
   1 MiB (`keycloak.go:162,202`) with truncation failing safe (decode error → lookup error → label
   kept); error bodies are truncated to 256 B (`keycloak.go:222-227`) and contain no credentials;
   no `InsecureSkipVerify` exists anywhere in the repo and the CA bundle is appended to the system
   pool with hard failure on parse error (`keycloak.go:72-87`).
3. **Secret handling — F-10, F-11, F-12.** The client secret is read only from the environment
   (`cmd/main.go:76-81`), never a flag, so it is absent from the pod spec text and process list; the
   overlay mounts it via `envFrom.secretRef` (`deploy/keycloak/kustomization.yaml:20-26`); it is
   never logged — errors carry status codes and 256 B response snippets only
   (`keycloak.go:158,195,222-227`); `setup-realm.sh` never prints it (`205-212`, length check only),
   writes it mode 600 under `umask 077` into a `mktemp -d` workdir cleaned by trap (`73-77`); the
   e2e run verified mode 600 and an explicit "no secret in results" check
   (`test/results/w3-keycloak-e2e.txt:86-89`). Residual channels: curl argv for the *admin*
   password/token (F-10), no rotation (F-11), un-ignored example path (F-12).
4. **RBAC and pod security — F-15, F-17.** ClusterRole is `get/list/watch/patch` on namespaces
   only, no create/update/delete and no Secrets access (`deploy/base/rbac.yaml:19-22`); the
   leader-election Role is namespaced and standard (`39-49`); token automount is left default
   (true), which the controller requires; pod securityContext sets `runAsNonRoot` +
   `RuntimeDefault` seccomp (`deployment.yaml:20-23`) and the container adds
   `allowPrivilegeEscalation:false`, `readOnlyRootFilesystem`, caps `ALL` dropped (`52-56`); the
   image runs as USER 65532 (`Containerfile:13`). The patch-all-namespaces grant is the minimum
   RBAC can express for this design; its blast radius should be narrowed by policy instead (F-17).
5. **setup-realm.sh — F-06, F-07, F-09, F-10, F-11.** The client gets only realm-management
   `view-users` within that client's mapping and standard/direct flows are off
   (`setup-realm.sh:166-169,179-184,230-245`); the e2e suite proves view-users cannot list clients
   (`test/e2e/keycloak_e2e_test.go:151-159`). But `view-users` inherently exposes the whole realm
   user directory (usernames, emails, names, all attributes) to this credential, and the controller
   requests `briefRepresentation=false` which pulls every attribute per user
   (`keycloak.go:137`) even though only one attribute is needed — accepted risk, mitigations are
   egress restriction and rotation. The script requires a master-realm admin via ROPG (`105-120`)
   where a realm-scoped admin would suffice for everything except `--create-realm`; and the
   `kc-admin-api` default-scope assignment (`192-202`) is correctly version-gated and a no-op on
   older Keycloaks.
6. **DoS/availability — F-08, F-03.** Lookups are timeout-bounded (10 s, `keycloak.go:68-70`),
   retries use the workqueue's capped backoff, and existing labels are kept on lookup failure
   (`namespace_controller.go:111-117`) — no unbounded retry loop and no flapping of established
   labels. Remaining risks: the 2-worker × 10 s throughput ceiling and per-event lookup
   amplification (F-08), and the fail-open `unknown` default for never-labelled namespaces during
   outages (F-03). A no-username namespace requeues every `--retry-after` (1 m) forever
   (`namespace_controller.go:93`) — bounded and lookup-free, acceptable.

## Checked and found sound (coverage)

| Area | Evidence |
|---|---|
| VAP fails closed | `deploy/base/vap-protect-label.yaml:11`, `deploy/base/vap-audit-missing-label.yaml:12` (`failurePolicy: Fail`) |
| VAP denies label removal and relabel by users | `deploy/base/vap-protect-label.yaml:22-26` (old != new project → Forbidden unless controller SA) |
| VAP userInfo not spoofable | `deploy/base/vap-protect-label.yaml:25` (server-asserted identity) |
| Subresource requests cannot alter labels | `deploy/base/vap-protect-label.yaml:13-17` + API semantics (status→`.status`, finalize→`spec.finalizers` only) |
| Wrong secret ≠ default label | `internal/lookup/lookup.go:13` (error taxonomy), `internal/lookup/keycloak.go:157-158`, `test/e2e/keycloak_e2e_test.go:108-116` |
| Token single-flight, early refresh, one 401 retry, never logged | `internal/lookup/keycloak.go:153-156,170-220` |
| URL encoding prevents injection/smuggling | `internal/lookup/keycloak.go:134-138,177-181` (Encode + PathEscape; username never in headers) |
| Response size caps, truncation fails safe | `internal/lookup/keycloak.go:162,202` (1 MiB LimitReader) |
| TLS verification has no insecure fallback | `internal/lookup/keycloak.go:72-87`; repo-wide grep: no `InsecureSkipVerify` |
| Error-body logging bounded, no credentials | `internal/lookup/keycloak.go:222-227` (256 B), `namespace_controller.go:115` (zap escapes control chars) |
| Secret never on a flag or in the pod-spec text | `cmd/main.go:76-81`, `deploy/keycloak/kustomization.yaml:20-26` |
| Merge patch touches only the two managed keys | `internal/controller/namespace_controller.go:132-146` |
| Label kept on lookup error (no flapping) | `internal/controller/namespace_controller.go:111-117` |
| Cache and reconcile restricted to selector; deleting namespaces skipped | `cmd/main.go:103-107`, `internal/controller/namespace_controller.go:79,156-158` |
| Label-value syntax enforced and re-validated | `internal/labelvalue/normalize.go:18-42` (charset, 63-char cap, `IsValidLabelValue` gate) |
| RBAC verbs minimal; no Secrets access; leader election namespaced | `deploy/base/rbac.yaml:19-49` |
| Pod hardening + non-root image | `deploy/base/deployment.yaml:20-23,52-56`, `Containerfile:13` (USER 65532) |
| Realm client locked down (SA-only, no user flows) | `deploy/keycloak/setup-realm.sh:166-169,179-184` |
| Attribute declared admin-view/edit, single-valued (KC 24+) | `deploy/keycloak/setup-realm.sh:147-156` |
| Input validation of realm/client/attribute names; path escaping in script | `deploy/keycloak/setup-realm.sh:63-66,79,123,161` |
| Secret file hygiene in setup script | `deploy/keycloak/setup-realm.sh:73-77,205-212` (umask 077, mktemp+trap, chmod 600, never printed) |
| e2e: view-users cannot list clients; no secret in results | `test/e2e/keycloak_e2e_test.go:151-159`, `test/results/w3-keycloak-e2e.txt:86-89` |
| e2e secret lives in gitignored workdir | `test/e2e/keycloak.sh:15`, `.gitignore` (`/test/e2e/.work/`) |
| Throwaway bootstrap creds confined to e2e container | `test/e2e/keycloak.sh:34` (not applicable to production) |

## Not verifiable from this repo (assumptions to confirm on a cluster)

- That Dev Spaces workspace users hold `admin`/`edit` in their workspace namespace with update
  rights on the Namespace object itself (basis of the F-01 exploit). Verify with a non-admin user:
  `oc annotate ns <own-ns> che.eclipse.org/username=x --overwrite` in a scratch project.
- The OpenShift username format/prefix assumption (`README.md:126-137`,
  `deploy/keycloak/keycloak-config.yaml:12-18`) — unverified; wrong `USERNAME_PREFIX` shifts every
  lookup to NotFound (fail-safe to `unknown`, but silently weakens the design).
- Whether `exact=true` is honored by the deployed Keycloak version (`keycloak.go:109-110`
  acknowledges this); the local `EqualFold` backstop covers partial matches but not F-04.
- VAP `objectSelector` old-vs-new semantics on the target Kubernetes version — the F-02 strip
  bypass works under either semantics (single update if new-object, two updates if old-object).
- Whether the platform's PSA-label restrictions (not relevant to `project`) or other admission
  plugins further constrain what the controller SA may patch (affects F-17 blast radius).
- Runtime behavior under load (F-08 numbers are analytic, from timeouts and worker counts, not
  measured; the README load test at `README.md:148` is still open).
