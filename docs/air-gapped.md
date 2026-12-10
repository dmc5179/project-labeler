# Air-gapped install (draft)

How to get project-labeler v0.1.1 onto a cluster with no internet access. **These steps have not
been run end to end**; they follow the OpenShift 4.22 "Disconnected environments" docs for
oc-mirror plugin v2. Replace `registry.example.internal` and `git.example.internal` with your
own hosts.

## What to mirror

| Item | Needed when | Source |
|---|---|---|
| Runtime image | Always | `quay.io/danclark/project-labeler:0.1.1@sha256:503de71a…288ac6` (full digest in `deploy/base/deployment.yaml`) |
| This Git repo (manifests, scripts) | Always | tag `v0.1.1` |

That is all. Keycloak is your own and is not mirrored. The Containerfile's base images aren't
needed inside: build on a connected host (see "Your own build").

## 1. Mirror the image

`deploy/airgap/imageset-config.yaml` lists the runtime image by digest.

1. On a connected host: `oc-mirror -c deploy/airgap/imageset-config.yaml file:///data/pl-mirror --v2`
2. Copy `/data/pl-mirror` (the tar archive plus `working-dir`) across the air gap.
3. Inside, on a host that can reach the registry:
   `oc-mirror -c deploy/airgap/imageset-config.yaml --from file:///data/pl-mirror docker://registry.example.internal --v2`
4. As cluster-admin, apply the generated mirror sets:
   `oc apply -f /data/pl-mirror/working-dir/cluster-resources` and check with `oc get imagedigestmirrorset`.

The Deployment pins the image by digest, so the ImageDigestMirrorSet redirects the pull to your
registry and **the manifests need no change**.

**Alternative (no IDMS):** point the image at your registry with a kustomize overlay:

```yaml
resources: [../base]          # or ../keycloak
images:
  - name: quay.io/danclark/project-labeler
    newName: registry.example.internal/danclark/project-labeler
    digest: sha256:503de71a5f82789050a7bbfcaad3150add949c1c4a3a5741fe35332525288ac6
```

## 2. Move the Git repo

1. Connected: `git bundle create project-labeler-v0.1.1.bundle --all`
   (or just the tag: `git bundle create project-labeler-v0.1.1.bundle v0.1.1`).
2. Check it: `git bundle verify project-labeler-v0.1.1.bundle`
3. Inside: `git clone project-labeler-v0.1.1.bundle project-labeler`, then
   `git remote set-url origin https://git.example.internal/<org>/project-labeler.git && git push origin --all && git push origin --tags`

Alternative: download the `v0.1.1` source tarball from the GitHub release/tags page (no Git history).

## 3. Disconnected setup notes

| Topic | What to do |
|---|---|
| Internal Keycloak CA | The controller reads a PEM bundle from `KEYCLOAK_CA_FILE` (or `--keycloak-ca-file`) and adds it to the system CAs. The repo sets neither and mounts no CA: put the CA in a ConfigMap, mount it into the `manager` container and add `KEYCLOAK_CA_FILE: /etc/keycloak-ca/ca.crt` to `deploy/keycloak/keycloak-config.yaml`. |
| Dev Spaces operator not in `openshift-operators` | Patch both VAPs as shown in the README ("Build and deploy"). |
| Red Hat build of Keycloak 26.6.8+ | The `project-labeler` client needs the `kc-admin-api` default client scope, or every lookup gets HTTP 401 (README "Keycloak setup"; `setup-realm.sh` adds it). |

## 4. Nothing downloads at run time

- The image holds one static Go binary on `ubi-minimal`. At start and while running it talks only
  to the Kubernetes API and, in Keycloak mode, to your `KEYCLOAK_URL`. It fetches no plugins,
  models, updates or schemas.
- The manifests in `deploy/` reference no remote kustomize bases or URLs; the only external
  reference is the image, which the IDMS (or the `images:` override) redirects.
- `setup-realm.sh` calls only your `KEYCLOAK_URL`.
- Development-only scripts do download, so run them on a connected machine: `hack/envtest.sh`
  (envtest binaries) and `test/e2e/keycloak.sh` (a Keycloak test image).

## 5. Your own build

Build on a connected host, where the Containerfile's `go mod download` can reach the Go module
proxy, then mirror your image instead of the public one:

1. `podman build -t quay.io/<org>/project-labeler:<tag> . && podman push quay.io/<org>/project-labeler:<tag>`
2. Get the digest (`skopeo inspect docker://quay.io/<org>/project-labeler:<tag> | jq -r .Digest`) and put
   `<image>:<tag>@<digest>` in `deploy/airgap/imageset-config.yaml` and `deploy/base/deployment.yaml`.
3. Mirror as in step 1.
