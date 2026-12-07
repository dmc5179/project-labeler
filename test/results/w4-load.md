# W4 load test: 1,000 Dev Spaces namespaces

Appended per run by `test/load/load_test.go` (TestLoad1000): envtest, deploy/base RBAC and VAPs,
manager impersonating `system:serviceaccount:project-labeler:project-labeler`, cache restricted to
`app.kubernetes.io/component=workspaces-namespace`, fake lookup with a fixed per-call latency.

## Run 2026-12-04T00:04:00Z: LOAD_WORKERS=2, LOAD_RESYNC=30s, LOAD_LOOKUP_LATENCY=20ms

| Metric | Value |
|---|---|
| Dev Spaces namespaces labelled | 1000 |
| Unrelated namespaces (no selector label) | 200 |
| Namespace creation wall time (20 creators) | 126ms |
| Time to label all 1000 (creation complete → all labelled) | 11.626s |
| Create start → all labelled | 11.751s |
| Lookup calls for initial labelling | 2000 over 24.653s (81.1/s; ~2 per namespace: create event + patch-triggered update) |
| Lookup calls per resync (SyncPeriod=30s) | 1000 (expected ~1000) |
| HeapAlloc after initial labelling | 5.8 MiB |
| Unrelated namespaces given a project label | 0 of 200 |

## Run 2026-12-04T00:05:11Z: LOAD_WORKERS=8, LOAD_RESYNC=30s, LOAD_LOOKUP_LATENCY=20ms

| Metric | Value |
|---|---|
| Dev Spaces namespaces labelled | 1000 |
| Unrelated namespaces (no selector label) | 200 |
| Namespace creation wall time (20 creators) | 129ms |
| Time to label all 1000 (creation complete → all labelled) | 2.859s |
| Create start → all labelled | 2.988s |
| Lookup calls for initial labelling | 2000 over 8.373s (238.9/s; ~2 per namespace: create event + patch-triggered update) |
| Lookup calls per resync (SyncPeriod=30s) | 1000 (expected ~1000) |
| HeapAlloc after initial labelling | 6.0 MiB |
| Unrelated namespaces given a project label | 0 of 200 |

## Interpretation

- **Time to label 1,000 namespaces:** 11.6s at `LOAD_WORKERS=2` vs 2.9s at `LOAD_WORKERS=8` —
  near-linear in the worker count, as expected: each reconcile is dominated by the 20ms lookup
  sleep, so sustained throughput ≈ workers / 20ms (~100/s vs ~400/s; measured 81/s and 239/s
  including reconcile and patch overhead). Creating the 1,200 namespaces took ~130ms either way,
  so all of the wall time is controller catch-up.
- **Lookups per resync:** exactly 1000 at both worker counts — one per namespace. The reconciler
  calls Lookup on every reconcile even when the label is already correct (it must, to notice
  Keycloak attribute changes), and the unchanged path patches nothing, so a resync costs 1000
  lookups and zero writes.
- **Keycloak load at the production 10m resync** (`--resync-period=10m`, the cmd default):
  1000 lookups / 600s ≈ **1.7 req/s averaged over the period**, independent of the worker count.
  The burst shape differs: workers=2 pushes ~100 req/s for ~10s every 10 min; workers=8 pushes
  ~400 req/s for ~2.5s every 10 min. Average Keycloak load is trivial either way — size the
  Keycloak Admin API (and any client-side rate limit) for the burst, not the average. Higher
  worker counts make the burst shorter but 4× taller; workers=2 is the gentler choice if the
  Keycloak path is shared with logins.
- **Initial labelling storm** (controller start, or Dev Spaces mass onboarding): ~2 lookups per
  namespace — the create event plus the update event triggered by the controller's own patch —
  i.e. 2000 lookups for 1000 namespaces. At 10k user namespaces the same storm is 20k lookups;
  same burst-vs-average logic as the resync.
- **Memory:** HeapAlloc after labelling ~6 MiB with 1000 namespaces in the restricted cache —
  the selector-restricted cache is cheap; no pressure signal at this scale.
- **envtest observation (not a controller bug):** informer resync ticks are not guaranteed every
  SyncPeriod. In these runs one tick was skipped (gap ≈ 2× SyncPeriod): client-go skips a resync
  when the listener's `nextResync` lands just after the reflector's tick, and watch
  re-establishment resets the resync ticker. A skipped tick stretches the gap but does not add
  lookups. The test therefore allows 2× SyncPeriod + 15s + one drain for a full resync.
- **Caveat:** envtest measures the controller, workqueue and cache faithfully, but patches/watches
  run against a local etcd with no network RTT — production labelling latency will be somewhat
  higher; lookup latency (20ms) dominates either way.


## Run 2026-12-04T00:08:15Z: LOAD_WORKERS=2, LOAD_RESYNC=30s, LOAD_LOOKUP_LATENCY=20ms

| Metric | Value |
|---|---|
| Dev Spaces namespaces labelled | 1000 |
| Unrelated namespaces (no selector label) | 200 |
| Namespace creation wall time (20 creators) | 215ms |
| Time to label all 1000 (creation complete → all labelled) | 11.66s |
| Create start → all labelled | 11.875s |
| Lookup calls for initial labelling | 2000 over 24.689s (81.0/s; ~2 per namespace: create event + patch-triggered update) |
| Lookup calls per resync (SyncPeriod=30s) | 1000 (expected ~1000) |
| HeapAlloc after initial labelling | 5.8 MiB |
| Unrelated namespaces given a project label | 0 of 200 |
