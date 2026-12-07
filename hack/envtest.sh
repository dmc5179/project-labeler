#!/usr/bin/env bash
# Runs the envtest integration suite (real kube-apiserver + etcd) in test/integration.
#
# Downloads the controller-runtime envtest binaries (kube-apiserver, etcd,
# kubectl) into ./bin (gitignored). Kubernetes 1.35.x matches OpenShift 4.22.
# If that minor is not available, run with another version, e.g.:
#   ENTEST_VERSION=1.34.x ./hack/envtest.sh
set -euo pipefail
cd "$(dirname "$0")/.."

ENTEST_VERSION="${ENTEST_VERSION:-1.35.x}"

export KUBEBUILDER_ASSETS="$(go run sigs.k8s.io/controller-runtime/tools/setup-envtest@latest \
  use "$ENTEST_VERSION" -p path --bin-dir "$PWD/bin")"
echo "KUBEBUILDER_ASSETS=${KUBEBUILDER_ASSETS}"

go test -tags integration -v -timeout 15m ./test/integration/ "$@"
