package controller

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	keycloakv1beta1 "github.com/Hostzero-GmbH/keycloak-operator/api/v1beta1"
	"github.com/Hostzero-GmbH/keycloak-operator/internal/keycloak"
)

func TestFinishCleanup(t *testing.T) {
	gone := fmt.Errorf("failed to get it: %w", apierrors.NewNotFound(schema.GroupResource{Resource: "things"}, "x"))

	for _, tc := range []struct {
		name string
		err  error
		done bool
		// counted is the error_type the outcome is counted as, if any.
		counted string
	}{
		{name: "deleted", done: true},
		{name: "not in a listing", err: fmt.Errorf("client x: %w", keycloak.ErrNotFound), done: true},
		{name: "404 from Keycloak", err: &keycloak.APIError{StatusCode: 404, Body: `{"error":"Could not find group"}`}, done: true},
		{name: "404 from an ingress", err: &keycloak.APIError{StatusCode: 404, Body: "404 page not found"}, counted: "delete_error"},
		{name: "refused by Keycloak", err: &keycloak.APIError{StatusCode: 400, Body: `{"errorMessage":"Could not delete client"}`}, counted: "delete_error"},
		{name: "unreachable", err: errors.New("connection refused"), counted: "delete_error"},
		{name: "realm gone", err: gone, done: true},
		{name: "instance or Secret gone", err: fmt.Errorf("resolve: %w", instanceError(gone)), done: true, counted: "cleanup_skipped"},
		{name: "namespace rejected", err: fmt.Errorf("resolve: %w", &notAllowedError{namespace: "a", target: "b"}), done: true, counted: "cleanup_skipped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			controllerName := t.Name() // a label of its own, so the counters start at zero
			require.Equal(t, tc.done, finishCleanup(context.Background(), controllerName, tc.err))
			for _, errorType := range []string{"delete_error", "cleanup_skipped"} {
				want := 0.0
				if errorType == tc.counted {
					want = 1
				}
				require.Equal(t, want, testutil.ToFloat64(ReconcileErrors.WithLabelValues(controllerName, errorType)), errorType)
			}
		})
	}
}

// TestWriteDeleteFailed covers the one kind the reconcile tests leave out, and
// that the rest of the status survives.
func TestWriteDeleteFailed(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, keycloakv1beta1.AddToScheme(scheme))
	realm := &keycloakv1beta1.ClusterKeycloakRealm{
		ObjectMeta: metav1.ObjectMeta{Name: "shared"},
		Status:     keycloakv1beta1.ClusterKeycloakRealmStatus{Ready: true, RealmName: "shared"},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(realm).WithStatusSubresource(realm).Build()

	res, err := writeDeleteFailed(context.Background(), c, realm, errors.New("boom"))
	require.NoError(t, err)
	require.Equal(t, ErrorRequeueDelay, res.RequeueAfter)

	got := &keycloakv1beta1.ClusterKeycloakRealm{}
	require.NoError(t, c.Get(context.Background(), client.ObjectKeyFromObject(realm), got))
	require.False(t, got.Status.Ready)
	require.Equal(t, DeleteFailedReason, got.Status.Status)
	require.Contains(t, got.Status.Message, "boom")
	require.Equal(t, "shared", got.Status.RealmName)
	require.Len(t, got.Status.Conditions, 1)
	require.Equal(t, DeleteFailedReason, got.Status.Conditions[0].Reason)
}
