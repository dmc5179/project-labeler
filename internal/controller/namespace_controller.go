// Package controller labels OpenShift Dev Spaces user namespaces with a value
// looked up from an identity source (for example project=<Keycloak attribute>).
package controller

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/dmc5179/project-labeler/internal/labelvalue"
	"github.com/dmc5179/project-labeler/internal/lookup"
)

// Label sources recorded in the source annotation.
const (
	SourceDefault        = "default"         // lookup answered "not found"
	SourceNoUsername     = "no-username"     // namespace has no username annotation (yet)
	SourceInvalidValue   = "invalid-value"   // attribute could not be turned into a label value
	SourceLookupDegraded = "lookup-degraded" // lookup failed and no label existed yet
	SourceNameMismatch   = "name-mismatch"   // namespace name does not match NamespaceTemplate for the annotated user
)

var reconcileResults = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "project_labeler_reconcile_total",
	Help: "Namespace reconciles by outcome.",
}, []string{"outcome"})

func init() { metrics.Registry.MustRegister(reconcileResults) }

// NamespaceReconciler sets LabelKey on every namespace matching Selector.
type NamespaceReconciler struct {
	client.Client
	Lookup lookup.Lookup

	// Selector identifies Dev Spaces user namespaces
	// (app.kubernetes.io/component=workspaces-namespace by default).
	Selector k8slabels.Selector
	// UsernameAnnotation holds the OpenShift username (che.eclipse.org/username).
	UsernameAnnotation string
	// UsernamePrefix is stripped from the username before lookup. Set it to
	// the claimMappings.username prefix of the cluster's external OIDC config.
	UsernamePrefix string

	// NamespaceTemplate binds the username annotation to the namespace name:
	// when set (for example "<username>-devspaces"), the namespace name must
	// equal ExpectedNamespace(NamespaceTemplate, annotation) or the namespace
	// gets DefaultValue without a lookup. Users cannot rename namespaces, so a
	// forged annotation cannot borrow another user's value. Empty disables it.
	NamespaceTemplate string

	LabelKey         string // e.g. "project"
	DefaultValue     string // e.g. "unknown"
	SourceAnnotation string // records why the label has its value

	// RetryAfter re-checks namespaces that got a fallback value.
	RetryAfter time.Duration
	// UsernameGracePeriod is how long a namespace without the username
	// annotation is left unlabelled after its creation, giving Dev Spaces
	// time to add the annotation on first login (see README, "Dev Spaces
	// first-login race"). Zero restores the old behaviour: apply the default
	// immediately.
	UsernameGracePeriod time.Duration
	// Now is the clock used to measure a namespace's age for the grace
	// period. Defaults to time.Now; tests inject a fixed clock instead of
	// sleeping.
	Now func() time.Time
	// DryRun logs intended changes without patching.
	DryRun bool
	// MaxConcurrentReconciles bounds parallel lookups.
	MaxConcurrentReconciles int
}

// now returns the reconciler's clock.
func (r *NamespaceReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Reconcile computes the desired label for one namespace and patches it.
func (r *NamespaceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx).WithValues("namespace", req.Name)

	var ns corev1.Namespace
	if err := r.Get(ctx, req.NamespacedName, &ns); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if !ns.DeletionTimestamp.IsZero() || !r.Selector.Matches(k8slabels.Set(ns.Labels)) {
		return ctrl.Result{}, nil
	}

	rawUsername := ns.Annotations[r.UsernameAnnotation]
	username := strings.TrimPrefix(rawUsername, r.UsernamePrefix)
	current, hasLabel := ns.Labels[r.LabelKey]

	desired, source := r.DefaultValue, SourceDefault
	var lookupErr error
	var result ctrl.Result

	switch {
	case username == "":
		if age := r.now().Sub(ns.CreationTimestamp.Time); r.UsernameGracePeriod > 0 && age < r.UsernameGracePeriod {
			// First-login grace period: Dev Spaces creates the namespace and
			// only adds the username annotation a second or two later, with a
			// stale full PUT that would drop our label (see README). Leave the
			// namespace untouched until the annotation arrives or the grace
			// period runs out; the watch event for the annotation relabels at
			// once.
			remaining := r.UsernameGracePeriod - age
			if age < 0 {
				// The controller clock is behind the API server (the
				// namespace's creationTimestamp lies in the future), so the
				// wait stretches by the clock skew. Safe direction, but a
				// persistent offset is an NTP smell worth one log line.
				logger.Info("controller clock behind API server", "age", age.String())
			}
			// Requeue after the remaining grace only (floored at 1s to never
			// busy-loop): --retry-after is the re-check interval for
			// namespaces that already carry a fallback value, not the cadence
			// for the grace window.
			requeue := max(remaining, time.Second)
			reconcileResults.WithLabelValues("waiting_for_username").Inc()
			logger.V(1).Info("waiting for username annotation", "age", age.String(), "remaining", remaining.String())
			return ctrl.Result{RequeueAfter: requeue}, nil
		}
		source = SourceNoUsername
		result.RequeueAfter = r.RetryAfter
	case r.NamespaceTemplate != "" &&
		ns.Name != ExpectedNamespace(r.NamespaceTemplate, rawUsername) &&
		ns.Name != ExpectedNamespace(r.NamespaceTemplate, username):
		// Annotation does not belong to this namespace: never look it up.
		// Both renderings (with and without UsernamePrefix) are accepted
		// because it is not yet verified which one Dev Spaces uses.
		source = SourceNameMismatch
		logger.Info("namespace name does not match the template for the annotated user; applying default",
			"user", username, "expected", ExpectedNamespace(r.NamespaceTemplate, username))
	default:
		raw, err := r.Lookup.Lookup(ctx, username)
		switch {
		case err == nil:
			if v, ok := labelvalue.Normalize(raw); ok {
				desired, source = v, r.Lookup.Name()
			} else {
				source = SourceInvalidValue
				logger.Info("attribute value is not usable as a label value; applying default", "user", username, "raw", raw)
			}
		case errors.Is(err, lookup.ErrNotFound):
			// default value, source "default"
		default:
			lookupErr = err
		}
	}

	if lookupErr != nil {
		if hasLabel {
			// Keep the last known value; retry with backoff.
			reconcileResults.WithLabelValues("lookup_error_kept").Inc()
			logger.Error(lookupErr, "lookup failed; keeping current label", "user", username, "label", current)
			return ctrl.Result{}, lookupErr
		}
		source = SourceLookupDegraded // apply default now, retry below
	}

	if hasLabel && current == desired && ns.Annotations[r.SourceAnnotation] == source {
		reconcileResults.WithLabelValues("unchanged").Inc()
		return result, lookupErr
	}

	if r.DryRun {
		reconcileResults.WithLabelValues("dry_run").Inc()
		logger.Info("dry run: would set label", "user", username, "from", current, "to", desired, "source", source)
		return result, lookupErr
	}

	base := ns.DeepCopy()
	if ns.Labels == nil {
		ns.Labels = map[string]string{}
	}
	if ns.Annotations == nil {
		ns.Annotations = map[string]string{}
	}
	ns.Labels[r.LabelKey] = desired
	ns.Annotations[r.SourceAnnotation] = source
	// Merge patch touches only these two keys, so concurrent edits to other
	// labels (for example by Dev Spaces) are not overwritten.
	if err := r.Patch(ctx, &ns, client.MergeFrom(base)); err != nil {
		reconcileResults.WithLabelValues("patch_error").Inc()
		return ctrl.Result{}, err
	}
	reconcileResults.WithLabelValues("labeled").Inc()
	logger.Info("labeled namespace", "user", username, "from", current, "to", desired, "source", source)
	return result, lookupErr
}

// SetupWithManager registers the controller. The manager cache should also be
// restricted to Selector (see cmd/main.go) so only Dev Spaces namespaces are
// held in memory.
func (r *NamespaceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	matches := predicate.NewPredicateFuncs(func(o client.Object) bool {
		return r.Selector.Matches(k8slabels.Set(o.GetLabels()))
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("project-labeler").
		For(&corev1.Namespace{}, builder.WithPredicates(matches)).
		WithOptions(controller.Options{MaxConcurrentReconciles: max(1, r.MaxConcurrentReconciles)}).
		Complete(r)
}
