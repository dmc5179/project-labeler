# W5b adversarial review of the fix commit — project-labeler

Date: 2026-12-03. Reviewer: adversarial review worker (commit `1239652` "Fix security
review findings F-01 F-02 F-04 F-05 F-07 F-10 F-12 F-13").
Method: full read of every changed file plus its callers; PoC tests executed and then
removed (copies kept in `test/results/w5b-poc/`): 5 controller unit PoCs
(`internal/controller/w5b_poc_test.go`) and 3 envtest PoCs
(`test/integration/w5b_poc_test.go`) against envtest Kubernetes 1.35, plus a local
curl echo-server PoC for `setup-realm.sh` secret handling. Everything below marked
**proven** was measured; **doc-read** items cite the upstream Kubernetes docs;
cluster-only behaviour (che-server, real Keycloak search semantics) is listed as
"not verifiable from this repo".

Threat model unchanged from `w5-security-review.md`: any authenticated user (in
particular a Dev Spaces workspace user, admin of their own workspace namespace) tries
to make the controller stamp `project=<a value that is not theirs>`; the label feeds
per-project egress decisions.

## Verdicts

| ID | Summary (as filed) | Verdict | Evidence |
|---|---|---|---|
| F-01 | Controller trusts the user-editable `che.eclipse.org/username` annotation | **partially fixed** | `internal/controller/namespace_controller.go:99-111`, `internal/controller/namespacename.go:27-36`, `cmd/main.go:40,72-77`; PoCs N-01/N-02/N-03 below |
| F-02 | VAP UPDATE-only + objectSelector matched the attacker-controlled new object | **fixed** (one caveat, N-05) | `deploy/base/vap-protect-label.yaml:26-42,44-50`; envtest PoCs |
| F-04 | Case-insensitive matching, first EqualFold match wins | **fixed** | `internal/lookup/keycloak.go:120-143`; `internal/lookup/keycloak_test.go:116-130` |
| F-05 | Disabled Keycloak users still resolve | **fixed** | `internal/lookup/keycloak.go:103-108,140-143`; `keycloak_test.go:117-124` |
| F-07 | `--test-user USER=VALUE` overwrites an existing real user | **fixed** | `deploy/keycloak/setup-realm.sh:253-278` (PUT branch deleted) |
| F-10 | Admin password and bearer token visible in curl argv | **fixed** | `deploy/keycloak/setup-realm.sh:83-96,109-123`; curl PoC (no argv leak, mode 600) |
| F-12 | README `client-secret` example not gitignored | **fixed** | `.gitignore:6-7`, `README.md:111` |
| F-13 | `KEYCLOAK_URL` scheme not validated | **fixed** | `internal/lookup/keycloak.go:62-71,151-157`; `keycloak_test.go:134-150` |

## Detailed verdicts

### F-01 — partially fixed

What the fix does: the reconciler now looks the username up only when the namespace
name equals `ExpectedNamespace(--namespace-template, annotation)` — either the raw
annotation or the `--username-prefix`-stripped rendering
(`namespace_controller.go:103-111`, `namespacename.go:27-36`); otherwise the namespace
gets `project=unknown`, source `name-mismatch`, and **no lookup happens**
(`TestForgedUsernameAnnotationGetsDefaultWithoutLookup`,
integration `TestForgedAnnotationGetsDefault`). A template without `<username>` is
rejected at startup (`cmd/main.go:72-74`). This blocks the original attack as filed
(annotation of a *different*, differently-spelled user on your own namespace) — proven
by the existing tests.

Proven residual bypasses (all PoC-tested against HEAD):

1. **Normalisation collisions (proven)**: `ExpectedNamespace` is many-to-one. Attacker
   `bob.smith` (namespace `bob-smith-devspaces`) annotates with victim `bob_smith`;
   the template check passes because both users render to the same namespace name, and
   the controller looks up and stamps the **victim's** attribute
   (`test/results/w5b-poc/controller-unit-poc_test.go.txt`,
   `TestPocNormalisationCollisionBorrowsVictimValue`). Same for `bob.smith` /
   `bob-smith` / `bob--smith`, unicode-fold pairs (`josé`/`josè`), and **63-char
   truncation**: two usernames sharing a ≥53-char prefix truncate to the same name and
   one borrows the other (`TestPocTruncationCollisionBorrowsVictimValue`). README.md:46
   acknowledges the class but the named compensating control is Warn-only (N-04).
2. **Attacker-created namespace / pre-hijack (proven at controller level)**: the fix's
   claim "Users cannot rename namespaces" is true but incomplete — users with
   namespace-creation rights can *create* `victim-devspaces` (or any name matching the
   template for a Keycloak user who has not onboarded yet), then — because
   `vap-protect-identity-fields.yaml` is Warn+Audit and blocks nothing — add the
   selector label and the username annotation themselves; the controller cannot
   distinguish this from a real Dev Spaces namespace and stamps the victim's value
   (`TestPocSelfCreatedNamespacePreHijack`). Detail in N-01.
3. **Empty template (proven)**: `--namespace-template=""` disables the binding
   entirely and the original forgery works again with no collision needed
   (`TestPocEmptyTemplateDisablesTheCheck`); the only guard is a startup log line
   (`cmd/main.go:75-77`). Any `<userid>` template cannot use the check at all
   (`cmd/main.go:72-74` rejects it), forcing operators into the empty case. N-03.

Verdict rationale: the single unauthenticated-annotation path is closed for the common
case, but the identity binding rests entirely on a many-to-one name normalisation and
on a policy that ships in Warn mode; three of the four attack classes in the review
request (collisions, empty template, template without `<username>`) are resolved as
documented/compensated, not eliminated → partially fixed.

### F-02 — fixed

`deploy/base/vap-protect-label.yaml`: operations `["CREATE","UPDATE"]` (:30), no
objectSelector — the policy matches every namespace, so the old selector-strip bypass
is gone; validation requires the old `project` label to equal the new one (:38-40),
with a ternary that yields `''` at CREATE, which also denies label **removal** on
UPDATE (old `x` ≠ new `''`). Verified against envtest 1.35:

- CREATE with preset `project` denied (existing `TestVAPDeniesCreateWithPresetProject`
  plus PoC **server-side apply** create — `application/apply-patch+yaml` — also
  denied, and a CREATE *without* the label is allowed, proving the ternary evaluates
  oldObject=null without a CEL error rather than blanket-denying or bypassing).
- SSA UPDATE of the label (with `Force: true` so it is not stopped earlier by an SSA
  field-manager conflict) → denied. Plain PUT replacing the whole object → denied.
- Strip-then-set: the single UPDATE that removes the selector label and sets
  `project` is denied because the policy no longer narrows by selector (existing
  `TestVAPDeniesProjectAfterSelectorStrip`).
- Namespace DELETE+recreate can no longer carry a preset label (CREATE covered); the
  recreated namespace is label-less until first reconcile, which fails safe.
- Subresources (`namespaces/status`, `namespaces/finalize`) remain unmatched but
  cannot touch `metadata.labels` (unchanged from the prior review).

**matchCondition failure behaviour (doc-read, kubernetes.io VAP docs):** "In the
event of an error evaluating a match condition the policy is not evaluated …
Otherwise: for failurePolicy: Fail, reject the request". Both policies set
`failurePolicy: Fail` (`vap-protect-label.yaml:25`,
`vap-protect-identity-fields.yaml:22`), so a matchCondition error rejects the request
— fail-closed for the Deny policy. (I could not force a matchCondition CEL error in
envtest; this is the documented behaviour, not measured.)

Caveats: the `project-labeler-admins` exemption is reachable by **Impersonate-Group**
(proven, N-05, requires impersonate RBAC = admin-tier); the group name is assumed
un-prefixed (documented at :9-12); the controller SA is exempt from *all* validations
(F-17 unchanged, not claimed fixed).

### F-04 — fixed

`keycloak.go:122-139`: all EqualFold matches are collected; 0 → `ErrNotFound`; >1 →
wrapped `ErrNotFound` ("N Keycloak users match …"), so the controller fails safe to
`project=unknown` (source `default`) instead of silently picking the first. Covered by
`TestKeycloakDisabledAndAmbiguousUsersAreNotFound` (duplicate emails differing only by
case). The nondeterminism is gone; ambiguity detection depends on Keycloak's
`exact=true` search returning all case variants — if its exact search is
case-sensitive only the unique exact-case user is returned, which is the correct user;
either way the outcome fails safe. Unicode fold edges (KELVIN SIGN etc.) now either
resolve uniquely or fail safe. Residual (accepted, by design): two *distinct OpenShift*
users whose usernames fold together still share one Keycloak row — that is inherent to
case-folding, not a first-match bug.

### F-05 — fixed

`kcUser.Enabled *bool` (:104) and `!u.Enabled → wrapped ErrNotFound` (:141-143); the
lookup always sends `briefRepresentation=false` (:168), so `enabled` is populated.
A disabled user's namespaces drop to `project=unknown` on the next resync
(`namespace_controller.go:122-123` treats it as NotFound). Unit-tested
(`TestKeycloakDisabledAndAmbiguousUsersAreNotFound`). Residual (info): a response that
omits `enabled` entirely would be treated as enabled (nil check) — not reachable from
a conforming Keycloak with `briefRepresentation=false`.

### F-07 — fixed

The `PUT` branch that rewrote an existing user's attributes is deleted;
`--test-user` now only creates users and prints "left untouched" for existing ones
(`setup-realm.sh:253-278`, doc comment :33-36). The only write to users is the POST in
the `USER_ID`-empty branch (:266). Edge (behaviour change, not a security issue): if
`--test-user bob=…` is run where only `Bob` exists and Keycloak's exact search is
case-sensitive, the script POSTs a duplicate and dies on the 409 loudly — no
modification occurs.

### F-10 — fixed

- Password: `admin_login` pipes it to curl stdin via
  `printf '%s' "$KEYCLOAK_ADMIN_PASSWORD" | curl … --data-urlencode "password@-"`
  (:109-118). PoC (echo server): the password arrives correctly url-encoded in the
  body; 30 `ps -eo args` samples during in-flight requests found **no** password or
  token in any argv.
- Token: `kc()` writes `Authorization: Bearer …` to `$WORKDIR/auth-header` and passes
  `-H "@$AUTH_HEADER"` (:83-96). The file sits in a `mktemp -d` directory created
  under `umask 077` (:73-78), PoC-confirmed mode **600**, removed by the EXIT trap.
- Curl call inventory: only two sites (`kc()` :94, `admin_login` :112); no other
  secret-bearing curl exists in `deploy/` or `test/e2e/` (e2e's single curl is a
  no-secret readiness probe, `test/e2e/keycloak.sh:45`).
- Observation (info): curl's `-H @file` transcodes non-ASCII header values (PoC sent
  `λ`, server received mojibake). Harmless here — Keycloak JWTs are ASCII-only — but
  the mechanism is only byte-safe for ASCII tokens.

### F-12 — fixed

`.gitignore:6-7` adds `client-secret` and `*.secret` (unanchored → any depth);
`README.md:111` now uses `"$HOME/.config/project-labeler/client-secret"`, outside the
repo. Both halves of the finding are addressed.

### F-13 — fixed

`keycloak.go:62-71` parses the base URL and requires scheme `https`, allowing plain
`http` only when `isLoopback(u.Hostname())` (:151-157: exact `localhost` or
`net.ParseIP(...).IsLoopback()`). Rejected (unit-tested,
`TestNewKeycloakRequiresHTTPSExceptLoopback`): `http://keycloak.example.com`,
`http://10.0.0.1:8080`, bare hostname, `ftp://`. Additional vectors reasoned through
the code: `http://localhost.evil.com`, `http://127.0.0.1.nip.io`,
`http://localhost@evil.com` (userinfo), `http://0x7f.0.0.1`, `http://127.1` and
uppercase schemes are all rejected (ParseIP/hostname mismatch; `url.Parse` lowercases
the scheme). Accepted by design: `http://localhost`, `http://127.0.0.1`,
`http://[::1]` (IPv6 loopback), and IPv6-with-zone is conservatively rejected. No
plain-`http` Keycloak URL ships in `deploy/` (`keycloak-config.yaml:8` is https).

## New findings

| ID | Severity | File:line | Finding / scenario | Recommended fix |
|---|---|---|---|---|
| N-01 | high | `internal/controller/namespace_controller.go:103-111` + `deploy/base/vap-protect-identity-fields.yaml:57-58` | The template binding trusts the namespace *name* alone. Any user with namespace-create rights creates `victim-devspaces` (or any name the victim's username would render to) before the victim onboards, adds the selector label and `che.eclipse.org/username=<victim>` — both allowed because the identity-fields policy is Warn-only — and the controller stamps the victim's attribute (PoC `TestPocSelfCreatedNamespacePreHijack`). Also defeats DELETE+recreate cycles. | Cross-check an immutable creator signal: require the namespace's `openshift.io/creator` annotation (server-set) to equal the annotated username before looking up; promote the identity-fields policy to Deny once the Dev Spaces identity is verified. |
| N-02 | high | `internal/controller/namespacename.go:27-36` | Normalisation is many-to-one: punctuation-swap (`bob.smith`/`bob_smith`/`bob-smith`), unicode variants (`josé`/`josè`) and 63-char truncation (shared ≥53-char prefix) let a user whose *own* namespace renders identically to the victim's borrow the victim's attribute; the template check passes by construction (PoCs `TestPocNormalisationCollisionBorrowsVictimValue`, `TestPocTruncationCollisionBorrowsVictimValue`). | Same creator check as N-01; additionally treat collision-prone usernames (non-`[-a-z0-9._]` chars, or longer than ~53 chars) as `name-mismatch`, and have `setup-realm.sh` warn when two known usernames normalise to the same namespace name. |
| N-03 | medium | `cmd/main.go:40,72-77` | `--namespace-template=""` (or any `<userid>` template, which :72-74 rejects, forcing the empty setting) silently disables the only controller-side identity binding; the sole guard is an `Info` log. `NAMESPACE_TEMPLATE` env default makes this reachable from a manifest typo. Empty-template deployments are exactly pre-fix F-01 (PoC `TestPocEmptyTemplateDisablesTheCheck`). | Require an explicit opt-in (e.g. `--allow-forged-username` alongside an empty template), export a metric/count when disabled, and document that `<userid>` deployments have no protection. |
| N-04 | medium | `deploy/base/vap-protect-identity-fields.yaml:57-58` | The fix's residual-risk statement (README.md:46) points to this policy as the cover for N-01/N-02, but it ships `Warn+Audit`: it blocks nothing, and its Deny promotion is gated on unverified assumptions (Dev Spaces acting as its SA; group naming). Until then N-01/N-02 are unmitigated in-repo. | Treat Deny promotion as load-bearing for the security claim (schedule it, add an e2e/CI assertion once the Dev Spaces identity is pinned, alert on `name-mismatch` outcomes as a collision detector). |
| N-05 | low | `deploy/base/vap-protect-label.yaml:32-36` (same pattern `vap-protect-identity-fields.yaml:34-38`) | Break-glass group exemption is reachable via impersonation: proven in envtest that `Impersonate-Group: project-labeler-admins` lets an otherwise-unprivileged identity set arbitrary `project` labels cluster-wide (`TestPocImpersonatedGroupExemption`). Requires `impersonate groups` RBAC (admin-tier), i.e. an attacker already holding escalation rights; `request.userInfo.username` for the controller SA is equally spoofable for anyone holding `impersonate users`. | Restrict `impersonate` RBAC on this group/user to break-glass holders, alert on any impersonation of them, and consider an exact-subject allowlist in matchConditions instead of a group. |
| N-06 | low | `deploy/base/vap-protect-label.yaml:35-36` | The exemption string is a hardcoded SA username; a kustomize `namePrefix`/namespace change or an HA second SA silently makes *every* controller patch cluster-wide fail (fail-closed availability, reconciler errors only), and conversely an OIDC group prefix silently removes the human break-glass path. | Read the SA name from the rendered manifest (kustomize configMapGenerator replacement) or exempt `system:serviceaccounts:project-labeler` as a group; add a startup canary patch whose failure is fatal. |
| N-07 | info | `deploy/keycloak/setup-realm.sh:85-89` | `curl -H @file` transcodes non-ASCII header values (PoC: `λ` arrived mojibake-encoded). Harmless for ASCII JWTs; a trap for anyone who later puts non-ASCII data in the header file. | One-line comment on the `kc()` helper: header file content must be ASCII. |

## Checked and found sound (fix-specific coverage)

| Area | Evidence |
|---|---|
| Forged annotation on a differently-named namespace → default, no lookup | `namespace_controller.go:103-111`; unit `TestForgedUsernameAnnotationGetsDefaultWithoutLookup`; envtest `TestForgedAnnotationGetsDefault` |
| Both raw and prefix-stripped renderings accepted (prefixed clusters still label) | `namespace_controller.go:104-105,107-108`; unit `TestNamespaceTemplateAcceptsPrefixedRendering` |
| Template without `<username>` rejected at startup | `cmd/main.go:72-74` |
| VAP CREATE + UPDATE cover SSA apply-create/apply-update and plain PUT | envtest PoC `TestPocSSAAndPUT` (all denied); CREATE without label allowed (CEL ternary sound) |
| VAP old==new comparison denies label removal | `vap-protect-label.yaml:38-40` (old `x` ≠ new `''`) |
| Protect-label policy is selector-free → strip-then-set impossible | `vap-protect-label.yaml:26-31`; envtest `TestVAPDeniesProjectAfterSelectorStrip` |
| identity-fields objectSelector matches the old object too on k8s 1.35 (comment :29-30 is correct) | envtest PoC `TestPocIdentityFieldsSelectorStrip`: strip update IS caught |
| Ambiguous/disabled Keycloak matches fail safe to `default` | `keycloak.go:132-143`; `keycloak_test.go:117-130` |
| Password/token absent from argv; auth-header file 600 and trap-cleaned | curl PoC (30 negative samples), `setup-realm.sh:73-78,83-96,109-118` |
| Existing `--test-user` targets never modified | `setup-realm.sh:253-278` |
| Secret file paths gitignored; README example outside the repo | `.gitignore:6-7`, `README.md:111` |
| https enforced; http loopback-only; bypass vectors rejected | `keycloak.go:62-71,151-157`; `keycloak_test.go:134-150` |

## Not verifiable from this repo (needs a cluster)

- che-server's actual namespace normalisation (assumption flagged in
  `namespacename.go:24-26`), and whether che-server appends a suffix on name
  collisions — both decide how often N-02 occurs in practice and whether legitimate
  users land in `name-mismatch`.
- Which identity Dev Spaces uses when creating/annotating user namespaces (SA vs end
  user) — decides whether promoting the identity-fields policy to Deny breaks logins
  (README.md:163-165 acknowledges).
- Keycloak `exact=true` case sensitivity — decides whether the F-04 ambiguity check
  ever sees both fold-variants; fails safe either way.
- matchCondition-error → reject behaviour is doc-read (kubernetes.io), not measured.
- OpenShift-specific: a custom project-request template that sets a `project` label
  would be denied for the creating (infra) identity under the Deny binding; check
  before rollout (`oc get projectrequest template`).

## Verification run

- `go test ./...` — PASS (controller, labelvalue, lookup).
- `KUBEBUILDER_ASSETS=... go test -count=1 -tags integration -v ./test/integration/`
  — PASS (14 tests incl. PoCs; re-run PASS after PoC removal).
- `gofmt -l .`, `go vet ./...` — clean.
- PoC files were deleted after the run; copies under `test/results/w5b-poc/` are
  inert evidence (renamed `.txt` so they cannot be compiled).
