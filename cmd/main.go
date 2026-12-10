// Command project-labeler watches OpenShift Dev Spaces user namespaces and labels
// each one with project=<value>, where the value comes from an identity source
// (Keycloak user attribute) or a default ("unknown").
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/dmc5179/project-labeler/internal/controller"
	"github.com/dmc5179/project-labeler/internal/lookup"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	var (
		selector       = flag.String("namespace-selector", "app.kubernetes.io/component=workspaces-namespace", "Label selector for Dev Spaces user namespaces.")
		usernameAnnot  = flag.String("username-annotation", "che.eclipse.org/username", "Namespace annotation holding the OpenShift username.")
		usernamePrefix = flag.String("username-prefix", envOr("USERNAME_PREFIX", ""), "Prefix stripped from the username before lookup (the external OIDC claimMappings.username prefix).")
		nsTemplate     = flag.String("namespace-template", envOr("NAMESPACE_TEMPLATE", "<username>-devspaces"), "Dev Spaces namespace template (CheCluster spec.devEnvironments.defaultNamespace.template). The namespace name must match it for the annotated user, or the default value is applied. Must contain <username>. Empty disables the check and requires --allow-unbound-username.")
		allowUnbound   = flag.Bool("allow-unbound-username", false, "Allow an empty --namespace-template, so the username annotation is trusted without checking the namespace name. Only safe if users can never edit namespace metadata (see README).")
		labelKey       = flag.String("label-key", "project", "Label key to set on matching namespaces.")
		defaultValue   = flag.String("default-value", "unknown", "Label value when no attribute is found.")
		sourceAnnot    = flag.String("source-annotation", "project-labeler/source", "Annotation recording where the label value came from.")
		lookupMode     = flag.String("lookup", envOr("LOOKUP_MODE", "static"), "Lookup mode: static (always default) or keycloak.")
		resync         = flag.Duration("resync-period", 10*time.Minute, "Full re-check of all namespaces (catches missed events and attribute changes).")
		retryAfter     = flag.Duration("retry-after", time.Minute, "Re-check interval for namespaces that received a fallback value.")
		gracePeriod    = flag.Duration("username-grace-period", 30*time.Second, "Wait this long after a namespace's creation for Dev Spaces to add the username annotation before applying the no-username default. During the wait the namespace has no project label (see README). Avoids the Dev Spaces first-login race. 0 disables the wait.")
		workers        = flag.Int("workers", 2, "Concurrent reconciles (parallel lookups).")
		dryRun         = flag.Bool("dry-run", false, "Log intended label changes without patching.")
		metricsAddr    = flag.String("metrics-bind-address", ":8080", "Metrics endpoint address (0 disables).")
		probeAddr      = flag.String("health-probe-bind-address", ":8081", "Health probe address.")
		leaderElect    = flag.Bool("leader-elect", true, "Enable leader election (required for more than one replica).")
		leaderNS       = flag.String("leader-election-namespace", "", "Namespace for the leader election lease (defaults to the pod namespace in-cluster).")

		kcURL       = flag.String("keycloak-url", envOr("KEYCLOAK_URL", ""), "Keycloak base URL, e.g. https://keycloak.example.com.")
		kcRealm     = flag.String("keycloak-realm", envOr("KEYCLOAK_REALM", ""), "Keycloak realm used by the cluster's external OIDC.")
		kcClientID  = flag.String("keycloak-client-id", envOr("KEYCLOAK_CLIENT_ID", ""), "Confidential client with the view-users role.")
		kcAttribute = flag.String("keycloak-attribute", envOr("KEYCLOAK_ATTRIBUTE", "project"), "Keycloak user attribute holding the label value.")
		kcMatch     = flag.String("keycloak-match-field", envOr("KEYCLOAK_MATCH_FIELD", "username"), "Keycloak field matched to the OpenShift username: username or email.")
		kcCAFile    = flag.String("keycloak-ca-file", envOr("KEYCLOAK_CA_FILE", ""), "Optional PEM CA bundle for Keycloak TLS.")
	)
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	setupLog := ctrl.Log.WithName("setup")

	if err := func() error {
		sel, err := k8slabels.Parse(*selector)
		if err != nil {
			return fmt.Errorf("parse namespace selector: %w", err)
		}
		if *nsTemplate != "" && !strings.Contains(*nsTemplate, controller.UsernamePlaceholder) {
			return fmt.Errorf("namespace template %q must contain %s (or be empty to disable the check)", *nsTemplate, controller.UsernamePlaceholder)
		}
		if *nsTemplate == "" {
			if !*allowUnbound {
				return fmt.Errorf("empty --namespace-template disables the username-to-namespace check; set --allow-unbound-username to accept that")
			}
			setupLog.Info("WARNING: namespace template check disabled; a forged username annotation can borrow another user's value")
		}

		var lk lookup.Lookup
		switch *lookupMode {
		case "static":
			lk = lookup.Static{}
		case "keycloak":
			// The client secret is read only from the environment (mounted
			// from a Secret), never from a flag, so it is not visible in the
			// pod spec or process list.
			lk, err = lookup.NewKeycloak(lookup.KeycloakConfig{
				BaseURL: *kcURL, Realm: *kcRealm, ClientID: *kcClientID,
				ClientSecret: os.Getenv("KEYCLOAK_CLIENT_SECRET"),
				Attribute:    *kcAttribute, MatchField: *kcMatch, CAFile: *kcCAFile,
			})
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("unknown lookup mode %q", *lookupMode)
		}

		scheme := runtime.NewScheme()
		if err := clientgoscheme.AddToScheme(scheme); err != nil {
			return err
		}

		mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
			Scheme:                  scheme,
			Metrics:                 metricsserver.Options{BindAddress: *metricsAddr},
			HealthProbeBindAddress:  *probeAddr,
			LeaderElection:          *leaderElect,
			LeaderElectionID:        "project-labeler.leader",
			LeaderElectionNamespace: *leaderNS,
			Cache: cache.Options{
				SyncPeriod: resync,
				// Only Dev Spaces user namespaces are cached and watched.
				ByObject: map[client.Object]cache.ByObject{&corev1.Namespace{}: {Label: sel}},
			},
		})
		if err != nil {
			return fmt.Errorf("create manager: %w", err)
		}

		if err := (&controller.NamespaceReconciler{
			Client: mgr.GetClient(), Lookup: lk, Selector: sel,
			UsernameAnnotation: *usernameAnnot, UsernamePrefix: *usernamePrefix,
			NamespaceTemplate: *nsTemplate,
			LabelKey:          *labelKey, DefaultValue: *defaultValue, SourceAnnotation: *sourceAnnot,
			RetryAfter: *retryAfter, UsernameGracePeriod: *gracePeriod,
			DryRun: *dryRun, MaxConcurrentReconciles: *workers,
		}).SetupWithManager(mgr); err != nil {
			return fmt.Errorf("set up controller: %w", err)
		}
		if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
			return err
		}
		if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
			return err
		}

		setupLog.Info("starting", "lookup", lk.Name(), "selector", sel.String(), "namespaceTemplate", *nsTemplate, "labelKey", *labelKey,
			"default", *defaultValue, "resync", resync.String(), "retryAfter", retryAfter.String(),
			"usernameGracePeriod", gracePeriod.String(), "dryRun", *dryRun)
		return mgr.Start(ctrl.SetupSignalHandler())
	}(); err != nil {
		setupLog.Error(err, "exiting")
		os.Exit(1)
	}
}
