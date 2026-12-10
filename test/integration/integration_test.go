//go:build integration

// Package integration runs the project-labeler controller against a real
// kube-apiserver and etcd (controller-runtime envtest), exercising the RBAC in
// deploy/base/rbac.yaml and both ValidatingAdmissionPolicies in deploy/base.
//
// Run it with ./hack/envtest.sh, which fetches the envtest binaries and sets
// KUBEBUILDER_ASSETS.
package integration

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/dmc5179/project-labeler/internal/controller"
	"github.com/dmc5179/project-labeler/internal/lookup"
)

const (
	selectorKey        = "app.kubernetes.io/component"
	selectorValue      = "workspaces-namespace"
	usernameAnnotation = "che.eclipse.org/username"
	labelKey           = "project"
	sourceAnnotation   = "project-labeler/source"
	defaultValue       = "unknown"
	controllerUser     = "system:serviceaccount:project-labeler:project-labeler"
	// managedByMsg is part of the denial message of
	// deploy/base/vap-protect-label.yaml.
	managedByMsg = "managed by project-labeler"
)

// mapLookup is the fake identity source: a map from username to raw attribute
// value; unknown users get lookup.ErrNotFound.
type mapLookup struct{ users map[string]string }

func (m mapLookup) Lookup(_ context.Context, username string) (string, error) {
	if v, ok := m.users[username]; ok {
		return v, nil
	}
	return "", lookup.ErrNotFound
}

func (mapLookup) Name() string { return "integration-fake" }

var (
	intLookup = mapLookup{users: map[string]string{"bob": "Team A", "dave": "Team A", "erin": "Team A", "frank": "Team A", "iris": "Team A", "kate": "Team A"}}
	testEnv   *envtest.Environment
	adminCfg  *rest.Config
	adminCS   *kubernetes.Clientset
	ctx       context.Context
	cancelCtx context.CancelFunc
	repoRoot  string
)

func TestMain(m *testing.M) {
	os.Exit(runSuite(m))
}

// runSuite starts envtest, applies deploy/base verbatim, starts the controller
// impersonating its ServiceAccount, waits for the policies to take effect, and
// runs the tests. It always stops the envtest control plane before returning.
func runSuite(m *testing.M) int {
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if assets == "" {
		fmt.Fprintln(os.Stderr, "KUBEBUILDER_ASSETS is not set; run ./hack/envtest.sh")
		return 1
	}
	root, err := moduleRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "find module root: %v\n", err)
		return 1
	}
	repoRoot = root

	testEnv = &envtest.Environment{BinaryAssetsDirectory: assets}
	cfg, err := testEnv.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "start envtest: %v\n", err)
		return 1
	}
	defer func() { _ = testEnv.Stop() }()

	// Admin clients only create fixtures; silence per-request warnings (the
	// audit policy fires on every Dev Spaces namespace create).
	cfg.WarningHandler = rest.NoWarnings{}
	adminCfg = cfg
	adminCS, err = kubernetes.NewForConfig(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "admin client: %v\n", err)
		return 1
	}

	ctx, cancelCtx = context.WithCancel(context.Background())
	defer cancelCtx()

	for _, name := range []string{"rbac.yaml", "vap-protect-label.yaml", "vap-audit-missing-label.yaml", "vap-protect-identity-fields.yaml"} {
		path := filepath.Join(repoRoot, "deploy", "base", name)
		if err := applyManifestFile(ctx, adminCS, path); err != nil {
			fmt.Fprintf(os.Stderr, "apply %s: %v\n", path, err)
			return 1
		}
	}
	// grantNamespaceEditor gives get/patch/update/create on namespaces to the
	// identities the VAP tests impersonate, so a denial is the VAP's, not
	// RBAC's (create is needed by the che CREATE case in test l).
	if err := grantNamespaceEditor(ctx, adminCS, "namespace-editor",
		rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "mallory"},
		rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "system:serviceaccount:openshift-devspaces:che"},
		rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "system:serviceaccount:openshift-devspaces:che-dashboard"},
		rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "system:serviceaccount:evil:devspaces-operator"},
	); err != nil {
		fmt.Fprintf(os.Stderr, "grant namespace editors: %v\n", err)
		return 1
	}

	if err := startController(); err != nil {
		fmt.Fprintf(os.Stderr, "start controller: %v\n", err)
		return 1
	}

	if err := waitForPolicies(ctx, adminCS); err != nil {
		fmt.Fprintf(os.Stderr, "validating admission policies did not take effect: %v\n", err)
		return 1
	}

	return m.Run()
}

// startController runs the reconciler in-process from a manager whose
// rest.Config impersonates the controller's ServiceAccount, so the RBAC rules
// and the VAP exception are exercised for real.
func startController() error {
	mgrCfg := rest.CopyConfig(adminCfg)
	mgrCfg.Impersonate = rest.ImpersonationConfig{
		UserName: controllerUser,
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:project-labeler"},
	}
	sel, err := k8slabels.Parse(selectorKey + "=" + selectorValue)
	if err != nil {
		return err
	}
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(mgrCfg, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		Cache: cache.Options{
			// Same restriction as cmd/main.go: only Dev Spaces user
			// namespaces are cached and watched.
			ByObject: map[client.Object]cache.ByObject{&corev1.Namespace{}: {Label: sel}},
		},
	})
	if err != nil {
		return fmt.Errorf("create manager: %w", err)
	}
	if err := (&controller.NamespaceReconciler{
		Client: mgr.GetClient(), Lookup: intLookup, Selector: sel,
		UsernameAnnotation: usernameAnnotation, NamespaceTemplate: "<username>-devspaces",
		LabelKey: labelKey, DefaultValue: defaultValue, SourceAnnotation: sourceAnnotation,
		RetryAfter: 500 * time.Millisecond, MaxConcurrentReconciles: 2,
		// Same first-login grace as the default --username-grace-period
		// (shortened here): namespaces without the username annotation are
		// left unlabelled for this long after creation.
		UsernameGracePeriod: 30 * time.Second,
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("set up controller: %w", err)
	}
	go func() {
		if err := mgr.Start(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "manager exited: %v\n", err)
		}
	}()
	return nil
}

// waitForPolicies polls until both ValidatingAdmissionPolicies are effective.
// Policies compile a few seconds after creation, so tests must not run before
// a known-bad request is actually denied.
func waitForPolicies(ctx context.Context, cs *kubernetes.Clientset) error {
	// 1. project-label-owned-by-controller: an admin patch changing project
	// on a Dev Spaces namespace must be denied. Each attempt uses a fresh
	// value so the patch really changes the label.
	name := "policy-warmup"
	if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{selectorKey: selectorValue},
		},
	}, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create warmup namespace: %w", err)
	}
	err := poll(30*time.Second, 500*time.Millisecond, func() (bool, string) {
		patch := fmt.Sprintf(`{"metadata":{"labels":{"project":"bad-%d"}}}`, time.Now().UnixNano())
		_, err := cs.CoreV1().Namespaces().Patch(ctx, name, types.MergePatchType, []byte(patch), metav1.PatchOptions{})
		if err != nil && strings.Contains(err.Error(), managedByMsg) {
			return true, ""
		}
		return false, fmt.Sprintf("project patch not denied yet: %v", err)
	})
	if err != nil {
		return err
	}
	// 2. project-label-missing: creating a Dev Spaces namespace must come
	// back with an admission warning.
	err = poll(30*time.Second, 500*time.Millisecond, func() (bool, string) {
		capture := &warningCapture{}
		wcs, err := warningClient(capture)
		if err != nil {
			return false, err.Error()
		}
		warn := fmt.Sprintf("policy-warmup-warn-%d", time.Now().UnixNano())
		if _, err := wcs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   warn,
				Labels: map[string]string{selectorKey: selectorValue},
			},
		}, metav1.CreateOptions{}); err != nil {
			return false, err.Error()
		}
		if capture.contains("no project label") {
			return true, ""
		}
		return false, "no admission warning yet"
	})
	if err != nil {
		return err
	}
	_ = cs.CoreV1().Namespaces().Delete(ctx, name, metav1.DeleteOptions{})
	return nil
}

// --- Test cases -----------------------------------------------------------

// a. A Dev Spaces namespace for bob gets project=team-a from the fake lookup
// (raw value "Team A", normalized) plus the source annotation.
func TestLookupValueIsLabeled(t *testing.T) {
	const name = "bob-devspaces"
	createNamespace(t, name,
		map[string]string{selectorKey: selectorValue},
		map[string]string{usernameAnnotation: "bob"})

	pollT(t, 20*time.Second, 250*time.Millisecond, func() (bool, string) {
		ns, err := adminCS.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		if got := ns.Labels[labelKey]; got != "team-a" {
			return false, fmt.Sprintf("label project=%q, want team-a", got)
		}
		if got := ns.Annotations[sourceAnnotation]; got != intLookup.Name() {
			return false, fmt.Sprintf("annotation %s=%q, want %q", sourceAnnotation, got, intLookup.Name())
		}
		return true, ""
	})
}

// b. A Dev Spaces namespace for a user the lookup does not know gets
// project=unknown.
func TestUnknownUserGetsDefault(t *testing.T) {
	const name = "carol-devspaces"
	createNamespace(t, name,
		map[string]string{selectorKey: selectorValue},
		map[string]string{usernameAnnotation: "carol"})

	pollT(t, 20*time.Second, 250*time.Millisecond, func() (bool, string) {
		ns, err := adminCS.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		if got := ns.Labels[labelKey]; got != defaultValue {
			return false, fmt.Sprintf("label project=%q, want %q", got, defaultValue)
		}
		return true, ""
	})
}

// c. A namespace without the workspaces-namespace label is never labelled.
func TestUnrelatedNamespaceIsNotLabeled(t *testing.T) {
	const name = "plain-namespace"
	createNamespace(t, name, map[string]string{"team": "platform"}, nil)

	time.Sleep(5 * time.Second)
	ns, err := adminCS.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get namespace: %v", err)
	}
	if _, ok := ns.Labels[labelKey]; ok {
		t.Fatalf("namespace without the selector label got %s=%q", labelKey, ns.Labels[labelKey])
	}
}

// d. VAP: mallory (who has RBAC get/patch/update on namespaces) may not change
// the project label on a Dev Spaces namespace.
func TestVAPDeniesProjectChangeByOtherUser(t *testing.T) {
	const name = "dave-devspaces"
	createNamespace(t, name,
		map[string]string{selectorKey: selectorValue},
		map[string]string{usernameAnnotation: "dave"})
	waitForProjectLabel(t, name, "team-a")

	mallory := impersonatedClient(t, "mallory")
	patch := `{"metadata":{"labels":{"project":"evil"}}}`
	_, err := mallory.CoreV1().Namespaces().Patch(ctx, name, types.MergePatchType, []byte(patch), metav1.PatchOptions{})
	if err == nil {
		t.Fatal("project patch by mallory was allowed, want denial")
	}
	if !strings.Contains(err.Error(), managedByMsg) {
		t.Fatalf("denial error %q does not contain %q", err.Error(), managedByMsg)
	}
}

// e. VAP: mallory changing an unrelated label on the same namespace is allowed.
func TestVAPAllowsOtherLabelChanges(t *testing.T) {
	const name = "erin-devspaces"
	createNamespace(t, name,
		map[string]string{selectorKey: selectorValue},
		map[string]string{usernameAnnotation: "erin"})
	waitForProjectLabel(t, name, "team-a")

	mallory := impersonatedClient(t, "mallory")
	patch := `{"metadata":{"labels":{"team":"platform"}}}`
	if _, err := mallory.CoreV1().Namespaces().Patch(ctx, name, types.MergePatchType, []byte(patch), metav1.PatchOptions{}); err != nil {
		t.Fatalf("unrelated label patch by mallory was denied: %v", err)
	}
	ns, err := adminCS.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get namespace: %v", err)
	}
	if got := ns.Labels["team"]; got != "platform" {
		t.Fatalf("label team=%q, want platform", got)
	}
	if got := ns.Labels[labelKey]; got != "team-a" {
		t.Fatalf("label project changed to %q, want team-a", got)
	}
}

// f. Audit policy: creating a Dev Spaces namespace without a project label
// returns an admission warning (validationActions Warn).
func TestMissingLabelCreateWarns(t *testing.T) {
	capture := &warningCapture{}
	cs, err := warningClient(capture)
	if err != nil {
		t.Fatalf("warning client: %v", err)
	}
	name := fmt.Sprintf("missing-label-%d", time.Now().UnixNano())
	if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Labels:      map[string]string{selectorKey: selectorValue},
			Annotations: map[string]string{usernameAnnotation: "warned-user"},
		},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create namespace: %v", err)
	}

	pollT(t, 20*time.Second, 250*time.Millisecond, func() (bool, string) {
		if capture.contains("no project label") {
			return true, ""
		}
		return false, `no warning containing "no project label" captured`
	})
}

// g. Controller: a namespace whose name does not match the template for the
// annotated user (mallory's namespace annotated with bob) gets the default and
// never bob's value.
func TestForgedAnnotationGetsDefault(t *testing.T) {
	const name = "mallory-devspaces"
	createNamespace(t, name,
		map[string]string{selectorKey: selectorValue},
		map[string]string{usernameAnnotation: "bob"})
	waitForProjectLabel(t, name, defaultValue)
	ns, err := adminCS.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := ns.Annotations[sourceAnnotation]; got != controller.SourceNameMismatch {
		t.Fatalf("source=%q, want %q", got, controller.SourceNameMismatch)
	}
}

// h. VAP: creating any namespace with project already set is denied.
func TestVAPDeniesCreateWithPresetProject(t *testing.T) {
	_, err := adminCS.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "preset-project", Labels: map[string]string{labelKey: "team-a"}},
	}, metav1.CreateOptions{})
	if err == nil || !strings.Contains(err.Error(), managedByMsg) {
		t.Fatalf("create with preset project: err=%v, want denial containing %q", err, managedByMsg)
	}
}

// i. VAP: removing the Dev Spaces selector label first does not open a path to
// set project afterwards (the label is protected on every namespace).
func TestVAPDeniesProjectAfterSelectorStrip(t *testing.T) {
	const name = "frank-devspaces"
	createNamespace(t, name,
		map[string]string{selectorKey: selectorValue},
		map[string]string{usernameAnnotation: "frank"})
	waitForProjectLabel(t, name, "team-a")

	mallory := impersonatedClient(t, "mallory")
	strip := `{"metadata":{"labels":{"` + selectorKey + `":null}}}`
	if _, err := mallory.CoreV1().Namespaces().Patch(ctx, name, types.MergePatchType, []byte(strip), metav1.PatchOptions{}); err != nil {
		t.Fatalf("selector strip (identity-fields policy is Warn only): %v", err)
	}
	set := `{"metadata":{"labels":{"project":"evil"}}}`
	_, err := mallory.CoreV1().Namespaces().Patch(ctx, name, types.MergePatchType, []byte(set), metav1.PatchOptions{})
	if err == nil || !strings.Contains(err.Error(), managedByMsg) {
		t.Fatalf("project patch after strip: err=%v, want denial containing %q", err, managedByMsg)
	}
}

// j. Identity-fields policy (Warn): changing the username annotation as a
// non-Dev Spaces identity returns a warning.
func TestIdentityFieldsChangeWarns(t *testing.T) {
	const name = "grace-devspaces"
	createNamespace(t, name,
		map[string]string{selectorKey: selectorValue},
		map[string]string{usernameAnnotation: "grace"})

	capture := &warningCapture{}
	cs, err := warningClient(capture)
	if err != nil {
		t.Fatal(err)
	}
	patch := `{"metadata":{"annotations":{"` + usernameAnnotation + `":"bob"}}}`
	if _, err := cs.CoreV1().Namespaces().Patch(ctx, name, types.MergePatchType, []byte(patch), metav1.PatchOptions{}); err != nil {
		t.Fatalf("annotation patch: %v", err)
	}
	if !capture.contains("managed by Dev Spaces") {
		t.Fatal(`no warning containing "managed by Dev Spaces"`)
	}
}

// k. Dev Spaces first-login race: a namespace created without the username
// annotation stays unlabelled during the grace period; when che adds the
// annotation the watch event relabels it immediately with the looked-up value.
func TestUsernameGracePeriodWaitsForAnnotation(t *testing.T) {
	const name = "iris-devspaces"
	createNamespace(t, name,
		map[string]string{selectorKey: selectorValue},
		nil) // no username annotation yet: the first-login state

	// Well inside the 30s grace period: no label, no source annotation.
	time.Sleep(time.Second)
	ns, err := adminCS.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get namespace: %v", err)
	}
	if got, ok := ns.Labels[labelKey]; ok {
		t.Fatalf("label set during the grace period: project=%q", got)
	}
	if got, ok := ns.Annotations[sourceAnnotation]; ok {
		t.Fatalf("source annotation set during the grace period: %s=%q", sourceAnnotation, got)
	}

	// che adds the username annotation; the watch re-reconciles and the
	// controller labels the namespace without waiting out the grace period.
	patch := `{"metadata":{"annotations":{"` + usernameAnnotation + `":"iris"}}}`
	if _, err := adminCS.CoreV1().Namespaces().Patch(ctx, name, types.MergePatchType, []byte(patch), metav1.PatchOptions{}); err != nil {
		t.Fatalf("add username annotation: %v", err)
	}
	pollT(t, 20*time.Second, 250*time.Millisecond, func() (bool, string) {
		ns, err := adminCS.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		if got := ns.Labels[labelKey]; got != "team-a" {
			return false, fmt.Sprintf("label project=%q, want team-a after the annotation arrived", got)
		}
		return true, ""
	})
}

// l. VAP: the Dev Spaces identities are exempt from the project-label policy,
// so the stale full PUT che sends during first login (built from a copy read
// before the label was set, and therefore dropping project) is allowed. The
// same PUT by any other identity is denied, including an SA that only shares
// the operator's short name in a different namespace. The exemption is exact
// and UPDATE-only: a sibling SA in the same namespace (che-dashboard) is not
// exempt, and even che cannot CREATE a namespace with project already set.
func TestVAPExemptsDevSpacesIdentities(t *testing.T) {
	const name = "kate-devspaces"
	createNamespace(t, name,
		map[string]string{selectorKey: selectorValue},
		map[string]string{usernameAnnotation: "kate"})
	waitForProjectLabel(t, name, "team-a")

	// staleFullPUT returns a full-object copy that would drop the project
	// label, the way che's first-login UPDATE does.
	staleFullPUT := func() *corev1.Namespace {
		ns, err := adminCS.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get namespace: %v", err)
		}
		ns = ns.DeepCopy()
		delete(ns.Labels, labelKey)
		return ns
	}

	// Exempt identity: the update is allowed (this is what fixes the race;
	// the controller relabels from the watch event right after).
	che := impersonatedClient(t, "system:serviceaccount:openshift-devspaces:che")
	if _, err := che.CoreV1().Namespaces().Update(ctx, staleFullPUT(), metav1.UpdateOptions{}); err != nil {
		t.Fatalf("full UPDATE by system:serviceaccount:openshift-devspaces:che must be allowed: %v", err)
	}
	waitForProjectLabel(t, name, "team-a") // controller relabels from the annotation

	// The same stale PUT by a normal user is denied by the policy.
	mallory := impersonatedClient(t, "mallory")
	_, err := mallory.CoreV1().Namespaces().Update(ctx, staleFullPUT(), metav1.UpdateOptions{})
	if err == nil || !strings.Contains(err.Error(), managedByMsg) {
		t.Fatalf("full UPDATE by mallory: err=%v, want denial containing %q", err, managedByMsg)
	}

	// An SA named devspaces-operator in another namespace is NOT exempt.
	evil := impersonatedClient(t, "system:serviceaccount:evil:devspaces-operator")
	_, err = evil.CoreV1().Namespaces().Update(ctx, staleFullPUT(), metav1.UpdateOptions{})
	if err == nil || !strings.Contains(err.Error(), managedByMsg) {
		t.Fatalf("full UPDATE by system:serviceaccount:evil:devspaces-operator: err=%v, want denial containing %q", err, managedByMsg)
	}

	// The che exemption is exact: a sibling ServiceAccount in the same
	// namespace (che-dashboard) performing the same stale PUT is denied.
	dashboard := impersonatedClient(t, "system:serviceaccount:openshift-devspaces:che-dashboard")
	_, err = dashboard.CoreV1().Namespaces().Update(ctx, staleFullPUT(), metav1.UpdateOptions{})
	if err == nil || !strings.Contains(err.Error(), managedByMsg) {
		t.Fatalf("full UPDATE by system:serviceaccount:openshift-devspaces:che-dashboard: err=%v, want denial containing %q", err, managedByMsg)
	}

	// The exemption is UPDATE-only: even che cannot CREATE a namespace with
	// project already preset (the first-login race is an UPDATE, and che never
	// needs to create one carrying the label).
	_, err = che.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "che-preset-project",
			Labels: map[string]string{selectorKey: selectorValue, labelKey: "team-a"},
		},
	}, metav1.CreateOptions{})
	if err == nil || !strings.Contains(err.Error(), managedByMsg) {
		t.Fatalf("create with preset project by che: err=%v, want denial containing %q", err, managedByMsg)
	}
}

// --- Helpers ---------------------------------------------------------------

// poll runs fn until it returns true or the timeout elapses.
func poll(timeout, interval time.Duration, fn func() (bool, string)) error {
	deadline := time.Now().Add(timeout)
	for {
		ok, why := fn()
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("condition not met within %s: %s", timeout, why)
		}
		time.Sleep(interval)
	}
}

// pollT is poll for use inside tests (t.Fatal on timeout).
func pollT(t *testing.T, timeout, interval time.Duration, fn func() (bool, string)) {
	t.Helper()
	if err := poll(timeout, interval, fn); err != nil {
		t.Fatal(err)
	}
}

// waitForProjectLabel polls until the namespace carries project=<want>.
func waitForProjectLabel(t *testing.T, name, want string) {
	t.Helper()
	pollT(t, 20*time.Second, 250*time.Millisecond, func() (bool, string) {
		ns, err := adminCS.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		if got := ns.Labels[labelKey]; got != want {
			return false, fmt.Sprintf("label project=%q, want %q", got, want)
		}
		return true, ""
	})
}

func createNamespace(t *testing.T, name string, labels, annotations map[string]string) *corev1.Namespace {
	t.Helper()
	ns, err := adminCS.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels, Annotations: annotations},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create namespace %s: %v", name, err)
	}
	return ns
}

func impersonatedClient(t *testing.T, username string, groups ...string) *kubernetes.Clientset {
	t.Helper()
	cfg := rest.CopyConfig(adminCfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: username, Groups: groups}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("client for %s: %v", username, err)
	}
	return cs
}

// warningCapture implements rest.WarningHandler and records warning texts.
type warningCapture struct {
	mu    sync.Mutex
	texts []string
}

func (w *warningCapture) HandleWarningHeader(_ int, _ string, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.texts = append(w.texts, text)
}

func (w *warningCapture) contains(substr string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.texts {
		if strings.Contains(s, substr) {
			return true
		}
	}
	return false
}

// warningClient returns an admin client whose warnings go to capture.
func warningClient(capture *warningCapture) (*kubernetes.Clientset, error) {
	cfg := rest.CopyConfig(adminCfg)
	cfg.WarningHandler = capture
	return kubernetes.NewForConfig(cfg)
}

// grantNamespaceEditor gives the given subjects get/patch/update/create on
// namespaces
// so the VAP, not RBAC, decides the outcome of the requests in tests d, i and l
// (the Dev Spaces identities impersonated there are otherwise unknown to RBAC).
func grantNamespaceEditor(ctx context.Context, cs *kubernetes.Clientset, name string, subjects ...rbacv1.Subject) error {
	role := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{""}, Resources: []string{"namespaces"},
			Verbs: []string{"get", "patch", "update", "create"},
		}},
	}
	if _, err := cs.RbacV1().ClusterRoles().Create(ctx, role, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	binding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name},
		Subjects:   subjects,
	}
	if _, err := cs.RbacV1().ClusterRoleBindings().Create(ctx, binding, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	return nil
}

// moduleRoot walks up to the directory containing go.mod.
func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found above %s", dir)
		}
		dir = parent
	}
}

// applyManifestFile decodes the multi-document YAML file at path from disk and
// creates every object in it. The deploy/base files are applied verbatim; they
// are not duplicated in Go.
func applyManifestFile(ctx context.Context, cs *kubernetes.Clientset, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for i, doc := range splitYAMLDocs(data) {
		var probe struct {
			Kind string `json:"kind"`
		}
		if err := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(doc), 4096).Decode(&probe); err != nil {
			return fmt.Errorf("doc %d: %w", i, err)
		}
		if err := createDoc(ctx, cs, probe.Kind, doc); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("doc %d (%s): %w", i, probe.Kind, err)
		}
	}
	return nil
}

// createDoc decodes one YAML document into the typed object for kind and
// creates it through the clientset.
func createDoc(ctx context.Context, cs *kubernetes.Clientset, kind string, doc []byte) error {
	decode := func(obj runtime.Object) error {
		return yaml.NewYAMLOrJSONDecoder(bytes.NewReader(doc), 4096).Decode(obj)
	}
	switch kind {
	case "Namespace":
		obj := &corev1.Namespace{}
		if err := decode(obj); err != nil {
			return err
		}
		_, err := cs.CoreV1().Namespaces().Create(ctx, obj, metav1.CreateOptions{})
		return err
	case "ServiceAccount":
		obj := &corev1.ServiceAccount{}
		if err := decode(obj); err != nil {
			return err
		}
		_, err := cs.CoreV1().ServiceAccounts(obj.Namespace).Create(ctx, obj, metav1.CreateOptions{})
		return err
	case "ClusterRole":
		obj := &rbacv1.ClusterRole{}
		if err := decode(obj); err != nil {
			return err
		}
		_, err := cs.RbacV1().ClusterRoles().Create(ctx, obj, metav1.CreateOptions{})
		return err
	case "ClusterRoleBinding":
		obj := &rbacv1.ClusterRoleBinding{}
		if err := decode(obj); err != nil {
			return err
		}
		_, err := cs.RbacV1().ClusterRoleBindings().Create(ctx, obj, metav1.CreateOptions{})
		return err
	case "Role":
		obj := &rbacv1.Role{}
		if err := decode(obj); err != nil {
			return err
		}
		_, err := cs.RbacV1().Roles(obj.Namespace).Create(ctx, obj, metav1.CreateOptions{})
		return err
	case "RoleBinding":
		obj := &rbacv1.RoleBinding{}
		if err := decode(obj); err != nil {
			return err
		}
		_, err := cs.RbacV1().RoleBindings(obj.Namespace).Create(ctx, obj, metav1.CreateOptions{})
		return err
	case "ValidatingAdmissionPolicy":
		obj := &admissionregistrationv1.ValidatingAdmissionPolicy{}
		if err := decode(obj); err != nil {
			return err
		}
		_, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, obj, metav1.CreateOptions{})
		return err
	case "ValidatingAdmissionPolicyBinding":
		obj := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
		if err := decode(obj); err != nil {
			return err
		}
		_, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, obj, metav1.CreateOptions{})
		return err
	default:
		return fmt.Errorf("unsupported kind %q", kind)
	}
}

// splitYAMLDocs splits a multi-document YAML stream on "---" separators,
// skipping empty documents.
func splitYAMLDocs(data []byte) [][]byte {
	var docs [][]byte
	for _, chunk := range bytes.Split(data, []byte("\n---")) {
		trimmed := bytes.TrimSpace(chunk)
		// A file may start with "---" itself.
		trimmed = bytes.TrimPrefix(trimmed, []byte("---"))
		if len(bytes.TrimSpace(trimmed)) > 0 {
			docs = append(docs, trimmed)
		}
	}
	return docs
}
