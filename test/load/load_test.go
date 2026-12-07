//go:build load

// Package load measures the project-labeler controller with 1,000 OpenShift
// Dev Spaces user namespaces against a fake identity source in envtest. It
// copies the setup pattern from test/integration (envtest, deploy/base
// manifests, manager impersonating the controller ServiceAccount) without
// importing that package.
//
// Run from the repo root:
//
//	export KUBEBUILDER_ASSETS="$(realpath bin/k8s/1.35.0-linux-amd64)"
//	LOAD_WORKERS=2 timeout 1500 go test -count=1 -tags load -run TestLoad1000 -v -timeout 25m ./test/load/
//
// Environment variables:
//
//	LOAD_WORKERS        MaxConcurrentReconciles (default 2)
//	LOAD_RESYNC         cache SyncPeriod (default 30s, so a resync happens during the test)
//	LOAD_LOOKUP_LATENCY fake Keycloak latency per lookup call (default 20ms)
//	LOAD_NAMESPACES     Dev Spaces namespaces to create (default 1000; smoke runs may lower it)
//
// Each run appends a markdown results table to test/results/w4-load.md.
package load

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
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

	unrelatedNamespaces = 200 // namespaces without the selector label
	creators            = 20  // parallel namespace creators
	// labelDeadline is the budget for labelling every Dev Spaces namespace.
	labelDeadline = 10 * time.Minute
	// quietFor is how long the lookup counter must not move before a burst
	// (initial labelling or one resync drain) is considered complete.
	quietFor = 3 * time.Second
)

// countingLookup simulates the Keycloak Admin API behind Dev Spaces: a fixed
// latency per call (default 20ms), an atomic call counter, and the mapping
// user-<n> -> "team-<n mod 10>". Users it does not know get ErrNotFound, so
// they would receive project=unknown.
type countingLookup struct {
	latency time.Duration
	calls   atomic.Int64
}

func (l *countingLookup) Lookup(_ context.Context, username string) (string, error) {
	l.calls.Add(1)
	if l.latency > 0 {
		time.Sleep(l.latency)
	}
	if suffix, ok := strings.CutPrefix(username, "user-"); ok {
		if n, err := strconv.Atoi(suffix); err == nil && n >= 0 {
			return fmt.Sprintf("team-%d", n%10), nil
		}
	}
	return "", lookup.ErrNotFound
}

func (*countingLookup) Name() string { return "load-fake" }

func TestLoad1000(t *testing.T) {
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if assets == "" {
		t.Fatal("KUBEBUILDER_ASSETS is not set; export it, e.g. export KUBEBUILDER_ASSETS=\"$(realpath bin/k8s/1.35.0-linux-amd64)\"")
	}
	workers := envInt(t, "LOAD_WORKERS", 2)
	resync := envDuration(t, "LOAD_RESYNC", 30*time.Second)
	latency := envDuration(t, "LOAD_LOOKUP_LATENCY", 20*time.Millisecond)
	nNamespaces := envInt(t, "LOAD_NAMESPACES", 1000)
	lk := &countingLookup{latency: latency}

	// Manager logs (one line per labelled namespace) would drown the test
	// output; t.Logf progress lines below are enough.
	ctrl.SetLogger(zap.New(zap.WriteTo(io.Discard)))

	// --- envtest + deploy/base, copied from test/integration ------------------
	root, err := moduleRoot()
	if err != nil {
		t.Fatalf("find module root: %v", err)
	}
	testEnv := &envtest.Environment{BinaryAssetsDirectory: assets}
	cfg, err := testEnv.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = testEnv.Stop() })
	// Silence admission warnings: the audit VAP fires on every Dev Spaces
	// namespace create.
	cfg.WarningHandler = rest.NoWarnings{}
	adminCS, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("admin client: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	for _, name := range []string{"rbac.yaml", "vap-protect-label.yaml", "vap-audit-missing-label.yaml", "vap-protect-identity-fields.yaml"} {
		path := filepath.Join(root, "deploy", "base", name)
		if err := applyManifestFile(ctx, adminCS, path); err != nil {
			t.Fatalf("apply %s: %v", path, err)
		}
	}

	// --- manager: selector-restricted cache, LOAD_WORKERS, LOAD_RESYNC --------
	mgrCfg := rest.CopyConfig(cfg)
	mgrCfg.Impersonate = rest.ImpersonationConfig{
		UserName: controllerUser,
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:project-labeler"},
	}
	sel, err := k8slabels.Parse(selectorKey + "=" + selectorValue)
	if err != nil {
		t.Fatalf("parse selector: %v", err)
	}
	scheme := k8sruntime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatalf("scheme: %v", err)
	}
	mgr, err := ctrl.NewManager(mgrCfg, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		Cache: cache.Options{
			SyncPeriod: &resync,
			// Same restriction as cmd/main.go: only Dev Spaces user
			// namespaces are cached and watched.
			ByObject: map[client.Object]cache.ByObject{&corev1.Namespace{}: {Label: sel}},
		},
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	if err := (&controller.NamespaceReconciler{
		Client: mgr.GetClient(), Lookup: lk, Selector: sel,
		UsernameAnnotation: usernameAnnotation, NamespaceTemplate: "<username>-devspaces",
		LabelKey: labelKey, DefaultValue: defaultValue, SourceAnnotation: sourceAnnotation,
		RetryAfter: time.Second, MaxConcurrentReconciles: workers,
	}).SetupWithManager(mgr); err != nil {
		t.Fatalf("set up controller: %v", err)
	}
	mgrCtx, mgrCancel := context.WithCancel(ctx)
	t.Cleanup(mgrCancel)
	go func() {
		if err := mgr.Start(mgrCtx); err != nil {
			fmt.Fprintf(os.Stderr, "manager exited: %v\n", err)
		}
	}()
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache sync failed")
	}
	// The controller registers its watch right after cache sync; give it a
	// moment so the first create events are not missed before the watch exists.
	time.Sleep(2 * time.Second)

	// --- create 1,000 Dev Spaces namespaces + 200 unrelated -------------------
	want := make(map[string]string, nNamespaces) // namespace -> expected team
	type job struct {
		name      string
		labels    map[string]string
		usernames string
	}
	jobs := make(chan job, nNamespaces+unrelatedNamespaces)
	for i := 0; i < nNamespaces; i++ {
		name := fmt.Sprintf("user-%d-devspaces", i)
		want[name] = fmt.Sprintf("team-%d", i%10)
		jobs <- job{
			name:      name,
			labels:    map[string]string{selectorKey: selectorValue},
			usernames: fmt.Sprintf("user-%d", i),
		}
	}
	for i := 0; i < unrelatedNamespaces; i++ {
		jobs <- job{name: fmt.Sprintf("plain-%d", i), labels: map[string]string{"team": "platform"}}
	}
	close(jobs)

	callsBefore := lk.calls.Load()
	tCreateStart := time.Now()
	var wg sync.WaitGroup
	var createErrs atomic.Int64
	for w := 0; w < creators; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: j.name, Labels: j.labels}}
				if j.usernames != "" {
					ns.Annotations = map[string]string{usernameAnnotation: j.usernames}
				}
				var err error
				for attempt := 0; attempt < 3; attempt++ {
					if _, err = adminCS.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{}); err == nil || apierrors.IsAlreadyExists(err) {
						err = nil
						break
					}
					time.Sleep(100 * time.Millisecond)
				}
				if err != nil {
					createErrs.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	tCreateEnd := time.Now()
	if n := createErrs.Load(); n > 0 {
		t.Fatalf("%d namespace creations failed", n)
	}
	createTime := tCreateEnd.Sub(tCreateStart)

	// --- wait until all Dev Spaces namespaces carry their team label ----------
	// The clock starts when all namespaces exist: how long does the controller
	// need to catch up on 1,000 unlabelled namespaces?
	var tAllLabelled time.Time
	deadline := time.Now().Add(labelDeadline)
	lastLog := time.Now()
	for {
		list, err := adminCS.CoreV1().Namespaces().List(ctx, metav1.ListOptions{
			LabelSelector: selectorKey + "=" + selectorValue,
		})
		if err != nil {
			t.Fatalf("list namespaces: %v", err)
		}
		labelled := 0
		for i := range list.Items {
			ns := &list.Items[i]
			if w, ok := want[ns.Name]; ok && ns.Labels[labelKey] == w {
				labelled++
			}
		}
		if labelled == len(want) {
			tAllLabelled = time.Now()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d/%d namespaces labelled within %s (lookup calls so far: %d)",
				labelled, len(want), labelDeadline, lk.calls.Load())
		}
		if time.Since(lastLog) >= 5*time.Second {
			t.Logf("labelled %d/%d, elapsed %s, lookups %d",
				labelled, len(want), time.Since(tCreateEnd).Round(time.Millisecond), lk.calls.Load())
			lastLog = time.Now()
		}
		time.Sleep(250 * time.Millisecond)
	}
	labelTime := tAllLabelled.Sub(tCreateEnd)
	totalTime := tAllLabelled.Sub(tCreateStart)

	// None of the unrelated namespaces may have been labelled.
	if bad := countProjectLabelled(t, adminCS, ctx, "team=platform"); bad != 0 {
		t.Fatalf("%d unrelated namespaces got a %s label", bad, labelKey)
	}

	// --- settle, then memory after initial labelling --------------------------
	// Let the initial-labelling burst drain fully: it is 2 lookups per
	// namespace (the create event plus the update event the controller's own
	// patch triggers), and its tail is still running when the last label
	// lands. Waiting for quiet (a) makes the initial-lookup count exact and
	// (b) keeps those in-flight reconciles out of the resync delta below.
	waitLookupQuiet(t, lk, 2*time.Minute)
	tSettled := time.Now()
	initialLookups := lk.calls.Load() - callsBefore
	initialWindow := tSettled.Sub(tCreateEnd)
	initialThroughput := float64(initialLookups) / initialWindow.Seconds()

	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	// --- lookups caused by one full resync ------------------------------------
	beforeResync := lk.calls.Load()
	// The cache re-delivers every cached namespace once per resync tick. The
	// tick cadence is not exactly SyncPeriod: client-go skips a resync when
	// the listener's nextResync lands just after the reflector's tick, and a
	// watch re-establishment resets the ticker, so one cycle can stretch to
	// ~2x SyncPeriod (observed in envtest). Hence 2x SyncPeriod + 15s (task
	// spec) + the expected drain time of one burst + quiet-detection slack.
	drain := latency * time.Duration(nNamespaces) / time.Duration(max(1, workers))
	resyncLookups := waitForResyncBurst(t, lk, beforeResync, 2*resync+15*time.Second+drain+10*time.Second)

	// The resync must not have touched the unrelated namespaces either.
	if bad := countProjectLabelled(t, adminCS, ctx, "team=platform"); bad != 0 {
		t.Fatalf("%d unrelated namespaces got a %s label after resync", bad, labelKey)
	}

	// --- summary --------------------------------------------------------------
	t.Logf("SUMMARY workers=%d resync=%s lookup_latency=%s namespaces=%d unrelated=%d",
		workers, resync, latency, nNamespaces, unrelatedNamespaces)
	t.Logf("SUMMARY creation_wall_time=%s (%d namespaces, %d parallel creators)",
		createTime.Round(time.Millisecond), nNamespaces+unrelatedNamespaces, creators)
	t.Logf("SUMMARY time_to_label_all=%s (from creation complete to all %d labelled)", labelTime.Round(time.Millisecond), nNamespaces)
	t.Logf("SUMMARY create_start_to_all_labelled=%s", totalTime.Round(time.Millisecond))
	t.Logf("SUMMARY initial_lookup_calls=%d over %s (%.1f/s; ~2 per namespace: create event + patch-triggered update event)",
		initialLookups, initialWindow.Round(time.Millisecond), initialThroughput)
	t.Logf("SUMMARY lookups_per_resync=%d (SyncPeriod=%s; expected ~%d, one per namespace)",
		resyncLookups, resync, nNamespaces)
	t.Logf("SUMMARY heap_alloc_after_labelling=%.1f MiB", float64(ms.HeapAlloc)/(1<<20))
	t.Logf("SUMMARY unrelated_namespaces_with_project_label=0/%d", unrelatedNamespaces)

	if err := appendResults(filepath.Join(root, "test", "results", "w4-load.md"),
		nNamespaces, workers, resync, latency,
		createTime, labelTime, totalTime, initialWindow, initialLookups, initialThroughput,
		resyncLookups, ms.HeapAlloc); err != nil {
		t.Logf("write results file: %v", err)
	}
}

// waitLookupQuiet fails the test if the lookup counter keeps moving for longer
// than timeout (i.e. reconciles are still in flight).
func waitLookupQuiet(t *testing.T, lk *countingLookup, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := lk.calls.Load()
	lastChange := time.Now()
	for {
		if time.Now().After(deadline) {
			t.Fatalf("lookup counter not quiet within %s (last value %d)", timeout, last)
		}
		time.Sleep(250 * time.Millisecond)
		c := lk.calls.Load()
		if c != last {
			last, lastChange = c, time.Now()
			continue
		}
		if time.Since(lastChange) >= quietFor {
			t.Logf("initial-labelling burst settled at %d lookup calls", last)
			return
		}
	}
}

// waitForResyncBurst waits for the next resync: the counter jumps once per
// cached namespace and then goes quiet again. It returns how many lookup calls
// that single resync caused (counter now minus start).
func waitForResyncBurst(t *testing.T, lk *countingLookup, start int64, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last, lastChange := start, time.Now()
	for {
		if time.Now().After(deadline) {
			t.Fatalf("no resync burst completed within %s (delta so far %d, last change %s ago)",
				timeout, last-start, time.Since(lastChange).Round(time.Millisecond))
		}
		time.Sleep(250 * time.Millisecond)
		c := lk.calls.Load()
		if c != last {
			last, lastChange = c, time.Now()
			continue
		}
		if last != start && time.Since(lastChange) >= quietFor {
			return int(last - start)
		}
	}
}

// countProjectLabelled lists namespaces with the given label selector and
// counts how many carry a project label.
func countProjectLabelled(t *testing.T, cs *kubernetes.Clientset, ctx context.Context, labelSelector string) int {
	t.Helper()
	list, err := cs.CoreV1().Namespaces().List(ctx, metav1.ListOptions{LabelSelector: labelSelector})
	if err != nil {
		t.Fatalf("list namespaces (%s): %v", labelSelector, err)
	}
	bad := 0
	for i := range list.Items {
		if _, ok := list.Items[i].Labels[labelKey]; ok {
			bad++
		}
	}
	return bad
}

// appendResults appends one markdown section per run to path. A short
// interpretation of the numbers is maintained in the file's closing section.
func appendResults(path string, nNamespaces, workers int, resync, latency, createTime, labelTime, totalTime, initialWindow time.Duration, initialLookups int64, initialThroughput float64, resyncLookups int, heapAlloc uint64) error {
	var b strings.Builder
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		b.WriteString("# W4 load test: 1,000 Dev Spaces namespaces\n\n" +
			"Appended per run by `test/load/load_test.go` (TestLoad1000): envtest, deploy/base RBAC and VAPs,\n" +
			"manager impersonating `system:serviceaccount:project-labeler:project-labeler`, cache restricted to\n" +
			"`app.kubernetes.io/component=workspaces-namespace`, fake lookup with a fixed per-call latency.\n\n")
	} else {
		// Separate this section from the previous run's table.
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "## Run %s: LOAD_WORKERS=%d, LOAD_RESYNC=%s, LOAD_LOOKUP_LATENCY=%s\n\n",
		time.Now().UTC().Format("2006-01-02T15:04:05Z"), workers, resync, latency)
	fmt.Fprintf(&b, "| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Dev Spaces namespaces labelled | %d |\n", nNamespaces)
	fmt.Fprintf(&b, "| Unrelated namespaces (no selector label) | %d |\n", unrelatedNamespaces)
	fmt.Fprintf(&b, "| Namespace creation wall time (%d creators) | %s |\n", creators, createTime.Round(time.Millisecond))
	fmt.Fprintf(&b, "| Time to label all %d (creation complete → all labelled) | %s |\n", nNamespaces, labelTime.Round(time.Millisecond))
	fmt.Fprintf(&b, "| Create start → all labelled | %s |\n", totalTime.Round(time.Millisecond))
	fmt.Fprintf(&b, "| Lookup calls for initial labelling | %d over %s (%.1f/s; ~2 per namespace: create event + patch-triggered update) |\n",
		initialLookups, initialWindow.Round(time.Millisecond), initialThroughput)
	fmt.Fprintf(&b, "| Lookup calls per resync (SyncPeriod=%s) | %d (expected ~%d) |\n", resync, resyncLookups, nNamespaces)
	fmt.Fprintf(&b, "| HeapAlloc after initial labelling | %.1f MiB |\n", float64(heapAlloc)/(1<<20))
	fmt.Fprintf(&b, "| Unrelated namespaces given a project label | 0 of %d |\n", unrelatedNamespaces)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(b.String())
	return err
}

func envInt(t *testing.T, key string, def int) int {
	t.Helper()
	if v := os.Getenv(key); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("%s=%q is not a positive integer", key, v)
		}
		return n
	}
	return def
}

func envDuration(t *testing.T, key string, def time.Duration) time.Duration {
	t.Helper()
	if v := os.Getenv(key); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			t.Fatalf("%s=%q is not a duration (e.g. 20ms, 30s)", key, v)
		}
		return d
	}
	return def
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
// are not duplicated in Go. (Copied from test/integration.)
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
// creates it through the clientset. (Copied from test/integration.)
func createDoc(ctx context.Context, cs *kubernetes.Clientset, kind string, doc []byte) error {
	decode := func(obj k8sruntime.Object) error {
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
// skipping empty documents. (Copied from test/integration.)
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
