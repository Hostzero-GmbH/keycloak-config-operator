package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	keycloakv1beta1 "github.com/Hostzero-GmbH/keycloak-operator/api/v1beta1"
	"github.com/Hostzero-GmbH/keycloak-operator/internal/keycloak"
	"github.com/Hostzero-GmbH/keycloak-operator/internal/telemetry"
)

// ClusterKeycloakRealmReconciler reconciles a ClusterKeycloakRealm object
type ClusterKeycloakRealmReconciler struct {
	client.Client
	Scheme        *runtime.Scheme
	ClientManager *keycloak.ClientManager
}

// +kubebuilder:rbac:groups=keycloak.hostzero.com,resources=clusterkeycloakrealms,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=keycloak.hostzero.com,resources=clusterkeycloakrealms/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=keycloak.hostzero.com,resources=clusterkeycloakrealms/finalizers,verbs=update
// +kubebuilder:rbac:groups=keycloak.hostzero.com,resources=clusterkeycloakinstances,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch

// Reconcile handles ClusterKeycloakRealm reconciliation
func (r *ClusterKeycloakRealmReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.FromContext(ctx)
	startTime := time.Now()
	controllerName := "ClusterKeycloakRealm"

	// Fetch the ClusterKeycloakRealm
	realm := &keycloakv1beta1.ClusterKeycloakRealm{}
	if err := r.Get(ctx, req.NamespacedName, realm); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		log.Error(err, "unable to fetch ClusterKeycloakRealm")
		RecordReconcile(controllerName, false, time.Since(startTime).Seconds())
		RecordError(controllerName, "fetch_error")
		return ctrl.Result{}, err
	}

	// Defer metrics recording
	defer func() {
		RecordReconcile(controllerName, realm.Status.Ready, time.Since(startTime).Seconds())
	}()

	// Handle deletion
	if !realm.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(realm, FinalizerName) {
			// Delete realm from Keycloak unless preserve annotation is set
			if ShouldPreserveResource(realm) {
				log.Info("preserving realm in Keycloak due to annotation", "annotation", PreserveResourceAnnotation)
			} else if realm.Spec.ManagementPolicy.IsObserve() {
				log.Info("preserving realm in Keycloak due to managementPolicy Observe")
			} else if err := r.deleteRealm(ctx, realm); !finishCleanup(ctx, controllerName, err) {
				return writeDeleteFailed(ctx, r.Client, realm, err)
			}

			// Remove finalizer
			controllerutil.RemoveFinalizer(realm, FinalizerName)
			if err := r.Update(ctx, realm); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	// Add finalizer if not present
	if !controllerutil.ContainsFinalizer(realm, FinalizerName) {
		controllerutil.AddFinalizer(realm, FinalizerName)
		if err := r.Update(ctx, realm); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{Requeue: true}, nil
	}

	// Get Keycloak client for this realm's instance
	kc, instanceRef, err := r.getKeycloakClient(ctx, realm)
	if err != nil {
		RecordError(controllerName, "instance_not_ready")
		return r.updateStatus(ctx, realm, false, "InstanceNotReady", err.Error(), instanceRef)
	}

	// Resolve the realm name from spec.realmName. realmDef.Realm is parsed only
	// so resolveIdentifier can reject a realm key set in definition.
	var realmDef struct {
		Realm string `json:"realm"`
	}
	if len(realm.Spec.Definition.Raw) > 0 {
		if err := json.Unmarshal(realm.Spec.Definition.Raw, &realmDef); err != nil {
			RecordError(controllerName, "invalid_definition")
			return r.updateStatus(ctx, realm, false, "InvalidDefinition", fmt.Sprintf("Failed to parse realm definition: %v", err), instanceRef)
		}
	}

	// Nested collections (clients, flows, components, ...) have their own CRDs.
	// Keycloak imports them only at realm creation and ignores them on the
	// realm PUT, so accepting them here would be a second home that never
	// updates and never settles in drift detection (#172).
	if err := rejectRealmNestedCollections(realm.Spec.Definition.Raw); err != nil {
		RecordError(controllerName, "unsupported_definition_field")
		return r.updateStatus(ctx, realm, false, UnsupportedDefinitionFieldReason, err.Error(), instanceRef)
	}

	realmName, err := resolveIdentifier("realmName", realm.Spec.RealmName, realmDef.Realm)
	if err != nil {
		RecordError(controllerName, "invalid_identifier")
		return r.updateStatus(ctx, realm, false, InvalidIdentifierReason, err.Error(), instanceRef)
	}
	if err := persistResolvedIdentifier(ctx, r.Client, realm, &realm.Status.RealmName, realmName); err != nil {
		return ctrl.Result{}, err
	}

	// managementPolicy Observe: read the realm, report readiness and drift,
	// never write to Keycloak.
	if realm.Spec.ManagementPolicy.IsObserve() {
		obs := observeRealm(ctx, kc, realm.Spec.Definition.Raw, realmName)
		if !obs.Ready {
			RecordError(controllerName, obs.errorLabel())
		}
		recordObservation(obs, &realm.Status.Conditions, &realm.Status.ResourcePath, fmt.Sprintf("/admin/realms/%s", realmName))
		return r.updateStatus(ctx, realm, obs.Ready, obs.Reason, obs.Message, instanceRef)
	}

	// Build the effective definition, injecting the resolved realm name and SMTP
	// credentials from secret if configured.
	definition := realm.Spec.Definition.Raw
	if len(definition) == 0 {
		definition = []byte("{}")
	}
	definition = setFieldInDefinition(definition, "realm", realmName)
	if realm.Spec.SmtpSecretRef != nil {
		smtpUser, smtpPassword, err := r.resolveSmtpSecret(ctx, realm)
		if err != nil {
			RecordError(controllerName, "secret_error")
			return r.updateStatus(ctx, realm, false, "SmtpSecretError", err.Error(), instanceRef)
		}
		definition = mergeSmtpCredentials(definition, smtpUser, smtpPassword)
	}

	// realmDefinitionsMatch cannot see changes to the masked smtpServer.password,
	// so a hash mismatch against the last applied definition forces the PUT (#143).
	desiredHash := definitionHash(definition)

	resourcePath := fmt.Sprintf("/admin/realms/%s", realmName)

	// Check if realm exists. Only a 404 says it does not; any other error leaves
	// that open, and the realm is not created on a guess.
	currentRaw, err := kc.GetRealmRaw(ctx, realmName)
	if err != nil && !keycloak.IsNotFound(err) {
		RecordError(controllerName, "lookup_error")
		return r.updateStatus(ctx, realm, false, LookupFailedReason, fmt.Sprintf("Failed to look up realm: %v", err), instanceRef)
	}
	if err != nil {
		// Realm doesn't exist, create it
		log.Info("creating realm", "realm", realmName)
		if err := kc.CreateRealmFromDefinition(ctx, definition); err != nil {
			RecordError(controllerName, "keycloak_api_error")
			return r.updateStatus(ctx, realm, false, "CreateFailed", fmt.Sprintf("Failed to create realm: %v", err), instanceRef)
		}
		realm.Status.LastAppliedDefinitionHash = desiredHash
		log.Info("realm created successfully", "realm", realmName)
		if err := recordResourcePath(ctx, r.Client, realm, &realm.Status.ResourcePath, resourcePath); err != nil {
			return ctrl.Result{}, err
		}
	} else {
		// Realm exists — check if update is needed
		if err := recordResourcePath(ctx, r.Client, realm, &realm.Status.ResourcePath, resourcePath); err != nil {
			return ctrl.Result{}, err
		}
		definition = mergeIDIntoDefinition(definition, idFromRaw(currentRaw))
		definition = preserveRealmFieldsResetOnUpdate(definition, currentRaw)

		hashChanged := desiredHash != realm.Status.LastAppliedDefinitionHash
		needsUpdate := hashChanged
		if !needsUpdate {
			needsUpdate = !realmDefinitionsMatch(definition, currentRaw)
		}

		if needsUpdate {
			driftKeys, _ := realmDriftKeys(definition, currentRaw)
			log.Info("updating realm", withDriftKeys(driftKeys, "realm", realmName, "definitionHashChanged", hashChanged)...)
			if err := kc.UpdateRealm(ctx, realmName, definition); err != nil {
				RecordError(controllerName, "keycloak_api_error")
				return r.updateStatus(ctx, realm, false, "UpdateFailed", fmt.Sprintf("Failed to update realm: %v", err), instanceRef)
			}
			realm.Status.LastAppliedDefinitionHash = desiredHash
			log.Info("realm updated successfully", "realm", realmName)
		} else {
			log.V(1).Info("realm already in sync, skipping update", "realm", realmName)
		}
	}

	// Update status
	return r.updateStatus(ctx, realm, true, "Ready", "Realm synchronized", instanceRef)
}

func (r *ClusterKeycloakRealmReconciler) getKeycloakClient(ctx context.Context, realm *keycloakv1beta1.ClusterKeycloakRealm) (*keycloak.Client, *keycloakv1beta1.InstanceRef, error) {
	if realm.Spec.ClusterInstanceRef != nil {
		name := realm.Spec.ClusterInstanceRef.Name
		kc, _, err := getKeycloakClientForClusterInstance(ctx, r.Client, r.ClientManager, name, "")
		return kc, &keycloakv1beta1.InstanceRef{ClusterInstanceRef: name}, err
	}

	if realm.Spec.InstanceRef != nil {
		key := types.NamespacedName{Name: realm.Spec.InstanceRef.Name, Namespace: realm.Spec.InstanceRef.Namespace}
		kc, _, err := getKeycloakClientForInstance(ctx, r.Client, r.ClientManager, key)
		return kc, &keycloakv1beta1.InstanceRef{InstanceRef: key.String()}, err
	}

	return nil, nil, fmt.Errorf("either instanceRef or clusterInstanceRef must be specified")
}

func (r *ClusterKeycloakRealmReconciler) deleteRealm(ctx context.Context, realm *keycloakv1beta1.ClusterKeycloakRealm) error {
	if realm.Status.ResourcePath == "" {
		log.FromContext(ctx).Info("realm never synchronized, leaving Keycloak unchanged")
		return nil
	}

	kc, _, err := r.getKeycloakClient(ctx, realm)
	if err != nil {
		return err
	}

	// Use spec.realmName so deletion never targets a different realm than the one
	// that was synchronized. Empty means never synchronized (unmigrated object).
	realmName := identifierValue(realm.Spec.RealmName)
	if realmName == "" {
		return nil
	}
	return kc.DeleteRealm(ctx, realmName)
}

func (r *ClusterKeycloakRealmReconciler) updateStatus(ctx context.Context, realm *keycloakv1beta1.ClusterKeycloakRealm, ready bool, status, message string, instanceRef *keycloakv1beta1.InstanceRef) (ctrl.Result, error) {
	realm.Status.Ready = ready
	realm.Status.Status = status
	realm.Status.Message = message
	realm.Status.Instance = instanceRef

	realm.Status.Conditions = setReadyCondition(realm.Status.Conditions, ready, status, message)
	if !realm.Spec.ManagementPolicy.IsObserve() {
		removeDriftedCondition(&realm.Status.Conditions)
	}

	return writeStatusIfChanged(ctx, r.Client, realm, ready)
}

func (r *ClusterKeycloakRealmReconciler) resolveSmtpSecret(ctx context.Context, realm *keycloakv1beta1.ClusterKeycloakRealm) (string, string, error) {
	ref := realm.Spec.SmtpSecretRef
	secret, err := getReferencedSecret(ctx, r.Client, ref.Namespace, ref.Name, "SMTP secret")
	if err != nil {
		return "", "", err
	}
	user, err := secretValue(secret, ref.UserKey, "user", "SMTP secret")
	if err != nil {
		return "", "", err
	}
	password, err := secretValue(secret, ref.PasswordKey, "password", "SMTP secret")
	if err != nil {
		return "", "", err
	}
	return user, password, nil
}

// SetupWithManager sets up the controller with the Manager
func (r *ClusterKeycloakRealmReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&keycloakv1beta1.ClusterKeycloakRealm{}).
		Watches(
			&corev1.Secret{},
			handler.EnqueueRequestsFromMapFunc(r.findClusterRealmsForSecret),
		).
		Complete(telemetry.WrapReconciler("ClusterKeycloakRealm", r))
}

// findClusterRealmsForSecret maps a Secret to ClusterKeycloakRealms that reference it via smtpSecretRef
func (r *ClusterKeycloakRealmReconciler) findClusterRealmsForSecret(ctx context.Context, obj client.Object) []reconcile.Request {
	secret := obj.(*corev1.Secret)

	var realmList keycloakv1beta1.ClusterKeycloakRealmList
	if err := r.List(ctx, &realmList); err != nil {
		return nil
	}

	var requests []reconcile.Request
	for _, realm := range realmList.Items {
		if realm.Spec.SmtpSecretRef != nil &&
			realm.Spec.SmtpSecretRef.Name == secret.Name &&
			realm.Spec.SmtpSecretRef.Namespace == secret.Namespace {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name: realm.Name,
				},
			})
		}
	}
	return requests
}
