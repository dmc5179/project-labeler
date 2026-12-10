package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/dmc5179/project-labeler/internal/lookup"
)

type fakeLookup struct {
	values map[string]string
	err    error
	calls  []string
}

func (f *fakeLookup) Name() string { return "keycloak" }
func (f *fakeLookup) Lookup(_ context.Context, u string) (string, error) {
	f.calls = append(f.calls, u)
	if f.err != nil {
		return "", f.err
	}
	if v, ok := f.values[u]; ok {
		return v, nil
	}
	return "", lookup.ErrNotFound
}

func devSpacesNS(name, user string, extra map[string]string) *corev1.Namespace {
	l := map[string]string{"app.kubernetes.io/component": "workspaces-namespace", "app.kubernetes.io/part-of": "che.eclipse.org"}
	for k, v := range extra {
		l[k] = v
	}
	ann := map[string]string{}
	if user != "" {
		ann["che.eclipse.org/username"] = user
	}
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: l, Annotations: ann}}
}

func newReconciler(lk lookup.Lookup, objs ...*corev1.Namespace) *NamespaceReconciler {
	b := fake.NewClientBuilder()
	for _, o := range objs {
		b = b.WithObjects(o)
	}
	sel, _ := k8slabels.Parse("app.kubernetes.io/component=workspaces-namespace")
	return &NamespaceReconciler{
		Client: b.Build(), Lookup: lk, Selector: sel,
		UsernameAnnotation: "che.eclipse.org/username", UsernamePrefix: "oidc:",
		NamespaceTemplate: "<username>-devspaces",
		LabelKey:          "project", DefaultValue: "unknown", SourceAnnotation: "project-labeler/source",
		RetryAfter: time.Minute,
	}
}

func reconcileNS(t *testing.T, r *NamespaceReconciler, name string) (ctrl.Result, *corev1.Namespace, error) {
	t.Helper()
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name}})
	var ns corev1.Namespace
	if getErr := r.Get(context.Background(), types.NamespacedName{Name: name}, &ns); getErr != nil {
		t.Fatalf("get namespace: %v", getErr)
	}
	return res, &ns, err
}

func TestLabelsFromLookupAndStripsPrefix(t *testing.T) {
	lk := &fakeLookup{values: map[string]string{"bob": "PROJECT 42"}}
	r := newReconciler(lk, devSpacesNS("bob-devspaces", "oidc:bob", nil))

	_, ns, err := reconcileNS(t, r, "bob-devspaces")
	if err != nil {
		t.Fatal(err)
	}
	if ns.Labels["project"] != "project-42" || ns.Annotations["project-labeler/source"] != "keycloak" {
		t.Fatalf("labels=%v annotations=%v", ns.Labels, ns.Annotations)
	}
	if ns.Labels["app.kubernetes.io/part-of"] != "che.eclipse.org" {
		t.Fatal("existing labels must be preserved")
	}
	if len(lk.calls) != 1 || lk.calls[0] != "bob" {
		t.Fatalf("lookup calls = %v, want [bob]", lk.calls)
	}
}

func TestStaticLookupAppliesDefault(t *testing.T) {
	r := newReconciler(lookup.Static{}, devSpacesNS("bob-devspaces", "bob", nil))
	_, ns, err := reconcileNS(t, r, "bob-devspaces")
	if err != nil || ns.Labels["project"] != "unknown" || ns.Annotations["project-labeler/source"] != SourceDefault {
		t.Fatalf("err=%v labels=%v annotations=%v", err, ns.Labels, ns.Annotations)
	}
}

// (a) Young namespace without the username annotation: inside the grace
// period nothing is patched, and the reconcile is requeued for the remaining
// grace time, independent of --retry-after.
func TestYoungNamespaceWithoutUsernameWaitsForAnnotation(t *testing.T) {
	ns := devSpacesNS("x-devspaces", "", nil)
	created := metav1.NewTime(time.Unix(1700000000, 0))
	ns.CreationTimestamp = created
	lk := &fakeLookup{}
	r := newReconciler(lk, ns)
	r.UsernameGracePeriod = 30 * time.Second
	r.Now = func() time.Time { return created.Add(10 * time.Second) } // 10s old

	res, got, err := reconcileNS(t, r, "x-devspaces")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Labels["project"]; ok {
		t.Fatalf("young namespace must not be labelled, labels=%v", got.Labels)
	}
	if _, ok := got.Annotations["project-labeler/source"]; ok {
		t.Fatalf("source annotation must not be set, annotations=%v", got.Annotations)
	}
	if len(lk.calls) != 0 {
		t.Fatalf("lookup must not run while waiting, calls=%v", lk.calls)
	}
	if res.RequeueAfter != 20*time.Second { // remaining grace
		t.Fatalf("RequeueAfter=%v, want remaining grace 20s", res.RequeueAfter)
	}

	// The wait requeue is the remaining grace only, uncoupled from
	// --retry-after (that interval re-checks namespaces that already got a
	// fallback value).
	r.RetryAfter = 15 * time.Second
	res, _, _ = reconcileNS(t, r, "x-devspaces")
	if res.RequeueAfter != 20*time.Second {
		t.Fatalf("RequeueAfter=%v, want 20s regardless of RetryAfter", res.RequeueAfter)
	}
}

// (e) A controller clock behind the API server gives a negative age: the
// namespace is still not patched and not looked up, and the requeue stretches
// to the grace period plus the skew (bounded, safe direction).
func TestClockBehindAPIServerWaitsOutNegativeAge(t *testing.T) {
	ns := devSpacesNS("x-devspaces", "", nil)
	created := metav1.NewTime(time.Unix(1700000000, 0))
	ns.CreationTimestamp = created
	lk := &fakeLookup{}
	r := newReconciler(lk, ns)
	r.UsernameGracePeriod = 30 * time.Second
	r.Now = func() time.Time { return created.Add(-10 * time.Second) } // 10s before creation

	res, got, err := reconcileNS(t, r, "x-devspaces")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Labels["project"]; ok {
		t.Fatalf("namespace must not be labelled, labels=%v", got.Labels)
	}
	if len(lk.calls) != 0 {
		t.Fatalf("lookup must not run while waiting, calls=%v", lk.calls)
	}
	if res.RequeueAfter != 40*time.Second { // grace + 10s skew
		t.Fatalf("RequeueAfter=%v, want grace+skew 40s", res.RequeueAfter)
	}
}

// (b) A namespace older than the grace period gets the old behaviour: default
// value with source no-username, requeued after RetryAfter.
func TestMissingUsernameAppliesDefaultAndRequeues(t *testing.T) {
	ns := devSpacesNS("x-devspaces", "", nil)
	ns.CreationTimestamp = metav1.NewTime(time.Now().Add(-5 * time.Minute))
	r := newReconciler(&fakeLookup{}, ns)
	r.UsernameGracePeriod = 2 * time.Minute

	res, ns2, err := reconcileNS(t, r, "x-devspaces")
	if err != nil || ns2.Labels["project"] != "unknown" || ns2.Annotations["project-labeler/source"] != SourceNoUsername {
		t.Fatalf("err=%v labels=%v", err, ns2.Labels)
	}
	if res.RequeueAfter != time.Minute {
		t.Fatalf("want requeue after 1m, got %v", res.RequeueAfter)
	}
}

// (c) A grace period of 0 restores the old behaviour exactly, even for a
// namespace created just now.
func TestZeroGracePeriodAppliesDefaultAtOnce(t *testing.T) {
	ns := devSpacesNS("x-devspaces", "", nil)
	ns.CreationTimestamp = metav1.NewTime(time.Now())
	r := newReconciler(&fakeLookup{}, ns) // UsernameGracePeriod zero value

	res, ns2, err := reconcileNS(t, r, "x-devspaces")
	if err != nil || ns2.Labels["project"] != "unknown" || ns2.Annotations["project-labeler/source"] != SourceNoUsername {
		t.Fatalf("err=%v labels=%v", err, ns2.Labels)
	}
	if res.RequeueAfter != time.Minute {
		t.Fatalf("want requeue after 1m, got %v", res.RequeueAfter)
	}
}

// (d) A young namespace that already carries the username annotation is
// labelled at once; the grace period only covers namespaces without it.
func TestYoungNamespaceWithUsernameIsLabeledAtOnce(t *testing.T) {
	ns := devSpacesNS("bob-devspaces", "oidc:bob", nil)
	created := metav1.NewTime(time.Unix(1700000000, 0))
	ns.CreationTimestamp = created
	lk := &fakeLookup{values: map[string]string{"bob": "team-b"}}
	r := newReconciler(lk, ns)
	r.UsernameGracePeriod = 2 * time.Minute
	r.Now = func() time.Time { return created.Add(time.Second) } // 1s old

	_, got, err := reconcileNS(t, r, "bob-devspaces")
	if err != nil || got.Labels["project"] != "team-b" || got.Annotations["project-labeler/source"] != "keycloak" {
		t.Fatalf("err=%v labels=%v annotations=%v", err, got.Labels, got.Annotations)
	}
}

func TestLookupOutageKeepsExistingLabel(t *testing.T) {
	ns0 := devSpacesNS("bob-devspaces", "bob", map[string]string{"project": "project-42"})
	r := newReconciler(&fakeLookup{err: errors.New("keycloak down")}, ns0)
	_, ns, err := reconcileNS(t, r, "bob-devspaces")
	if err == nil {
		t.Fatal("outage must return an error so the request is retried with backoff")
	}
	if ns.Labels["project"] != "project-42" {
		t.Fatalf("existing label must be kept, got %v", ns.Labels)
	}
}

func TestLookupOutageWithoutLabelAppliesDefault(t *testing.T) {
	r := newReconciler(&fakeLookup{err: errors.New("keycloak down")}, devSpacesNS("bob-devspaces", "bob", nil))
	_, ns, err := reconcileNS(t, r, "bob-devspaces")
	if err == nil || ns.Labels["project"] != "unknown" || ns.Annotations["project-labeler/source"] != SourceLookupDegraded {
		t.Fatalf("err=%v labels=%v annotations=%v", err, ns.Labels, ns.Annotations)
	}
}

func TestInvalidValueFallsBackToDefault(t *testing.T) {
	r := newReconciler(&fakeLookup{values: map[string]string{"bob": "!!!"}}, devSpacesNS("bob-devspaces", "bob", nil))
	_, ns, err := reconcileNS(t, r, "bob-devspaces")
	if err != nil || ns.Labels["project"] != "unknown" || ns.Annotations["project-labeler/source"] != SourceInvalidValue {
		t.Fatalf("err=%v labels=%v annotations=%v", err, ns.Labels, ns.Annotations)
	}
}

func TestAttributeChangeUpdatesLabel(t *testing.T) {
	lk := &fakeLookup{values: map[string]string{"bob": "a1"}}
	r := newReconciler(lk, devSpacesNS("bob-devspaces", "bob", nil))
	_, _, _ = reconcileNS(t, r, "bob-devspaces")
	lk.values["bob"] = "b2" // department changed in Keycloak; picked up on the next resync
	_, ns, _ := reconcileNS(t, r, "bob-devspaces")
	if ns.Labels["project"] != "b2" {
		t.Fatalf("want b2, got %v", ns.Labels)
	}
}

func TestIgnoresNonDevSpacesNamespaces(t *testing.T) {
	other := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "rhoai-project",
		Annotations: map[string]string{"che.eclipse.org/username": "bob"}}}
	lk := &fakeLookup{values: map[string]string{"bob": "a1"}}
	r := newReconciler(lk, other)
	_, ns, err := reconcileNS(t, r, "rhoai-project")
	if err != nil || ns.Labels["project"] != "" || len(lk.calls) != 0 {
		t.Fatalf("non-Dev Spaces namespace must be untouched: err=%v labels=%v calls=%v", err, ns.Labels, lk.calls)
	}
}

func TestDryRunDoesNotPatch(t *testing.T) {
	r := newReconciler(&fakeLookup{values: map[string]string{"bob": "a1"}}, devSpacesNS("bob-devspaces", "bob", nil))
	r.DryRun = true
	_, ns, err := reconcileNS(t, r, "bob-devspaces")
	if err != nil || ns.Labels["project"] != "" {
		t.Fatalf("dry run must not patch: err=%v labels=%v", err, ns.Labels)
	}
}

func TestForgedUsernameAnnotationGetsDefaultWithoutLookup(t *testing.T) {
	// mallory annotates her own namespace with bob's username.
	lk := &fakeLookup{values: map[string]string{"bob": "secret-project", "mallory": "team-m"}}
	r := newReconciler(lk, devSpacesNS("mallory-devspaces", "bob", map[string]string{"project": "team-m"}))

	_, ns, err := reconcileNS(t, r, "mallory-devspaces")
	if err != nil {
		t.Fatal(err)
	}
	if ns.Labels["project"] != "unknown" || ns.Annotations["project-labeler/source"] != SourceNameMismatch {
		t.Fatalf("labels=%v annotations=%v", ns.Labels, ns.Annotations)
	}
	if len(lk.calls) != 0 {
		t.Fatalf("lookup must not be called for a mismatched namespace, calls=%v", lk.calls)
	}
}

func TestNamespaceTemplateAcceptsPrefixedRendering(t *testing.T) {
	lk := &fakeLookup{values: map[string]string{"bob": "team-b"}}
	r := newReconciler(lk, devSpacesNS("oidc-bob-devspaces", "oidc:bob", nil))
	_, ns, err := reconcileNS(t, r, "oidc-bob-devspaces")
	if err != nil || ns.Labels["project"] != "team-b" {
		t.Fatalf("err=%v labels=%v", err, ns.Labels)
	}
}

func TestExpectedNamespace(t *testing.T) {
	for _, tc := range []struct{ tmpl, user, want string }{
		{"<username>-devspaces", "bob", "bob-devspaces"},
		{"<username>-devspaces", "Bob.Smith", "bob-smith-devspaces"},
		{"<username>-devspaces", "oidc:bob", "oidc-bob-devspaces"},
		{"<username>-devspaces", "bob@example.com", "bob-example-com-devspaces"},
		{"devspaces-<username>", "--x__y--", "devspaces-x-y"},
		{"<username>-devspaces", strings.Repeat("a", 62) + "-b", strings.Repeat("a", 62)},
	} {
		if got := ExpectedNamespace(tc.tmpl, tc.user); got != tc.want {
			t.Errorf("ExpectedNamespace(%q, %q) = %q, want %q", tc.tmpl, tc.user, got, tc.want)
		}
	}
}
