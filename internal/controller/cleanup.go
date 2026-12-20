package controller

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/Hostzero-GmbH/keycloak-operator/internal/keycloak"
)

// DeleteFailedReason is the status reason when the object could not be deleted
// in Keycloak. The finalizer stays and the deletion is retried.
const DeleteFailedReason = "DeleteFailed"

// finishCleanup logs and counts the outcome of deleting a resource's object in
// Keycloak and reports whether the resource's finalizer can be removed:
//
//   - no error, or Keycloak no longer has the object: yes.
//   - the instance or its credentials Secret is gone from Kubernetes: yes,
//     because waiting would block the deletion of a namespace for good. The
//     object may stay behind in Keycloak.
//   - spec.allowedNamespaces rejects the reference: yes. The operator must not
//     touch the object on behalf of that namespace, so it stays behind too.
//   - the realm or another parent is gone from Kubernetes: yes. Its deletion in
//     Keycloak took the object with it, or it was preserved on purpose.
//   - anything else: no. The object may still exist, and this resource is the
//     only record of it.
func finishCleanup(ctx context.Context, controllerName string, err error) bool {
	log := log.FromContext(ctx)

	var instanceGone *instanceGoneError
	var notAllowed *notAllowedError
	switch {
	case err == nil || keycloak.IsNotFound(err):
		return true
	case errors.As(err, &instanceGone) || errors.As(err, &notAllowed):
		RecordError(controllerName, "cleanup_skipped")
		log.Error(err, "cannot clean up in Keycloak, the object may be left behind there")
		return true
	case apierrors.IsNotFound(err):
		log.Info("skipping cleanup in Keycloak, the parent is already gone", "reason", err.Error())
		return true
	default:
		RecordError(controllerName, "delete_error")
		log.Error(err, "failed to delete from Keycloak, will retry")
		return false
	}
}

// writeDeleteFailed reports a failed deletion in obj's status. It leaves every
// other status field alone, because the retry needs the stored IDs.
func writeDeleteFailed(ctx context.Context, c client.Client, obj client.Object, deleteErr error) (ctrl.Result, error) {
	message := fmt.Sprintf("Failed to delete from Keycloak: %v", deleteErr)

	status := reflect.ValueOf(obj).Elem().FieldByName("Status")
	status.FieldByName("Ready").SetBool(false)
	status.FieldByName("Status").SetString(DeleteFailedReason)
	status.FieldByName("Message").SetString(message)
	conditions := status.FieldByName("Conditions").Addr().Interface().(*[]metav1.Condition)
	*conditions = setReadyCondition(*conditions, false, DeleteFailedReason, message)

	return writeStatusIfChanged(ctx, c, obj, false)
}
