package controller

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	keycloakv1beta1 "github.com/Hostzero-GmbH/keycloak-operator/api/v1beta1"
)

// TestRecordResourcePath_FirstStatusWrite runs against a real API server,
// because the fake client does not validate against the CRD schema: the path is
// the first thing some kinds ever write to their status, and the schema rejects
// a status without its required fields.
func TestRecordResourcePath_FirstStatusWrite(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	require.NoError(t, keycloakv1beta1.AddToScheme(scheme))
	testEnv := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("..", "..", "config", "crd", "bases")}}
	cfg, err := testEnv.Start()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, testEnv.Stop()) })
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)

	scope := newClientScopeFixture(`{"protocol":"openid-connect"}`)
	scope.ObjectMeta = metav1.ObjectMeta{Name: "groups-scope", Namespace: "default"}
	require.NoError(t, c.Create(ctx, scope))

	const path = "/admin/realms/test/client-scopes/id-1"
	require.NoError(t, recordResourcePath(ctx, c, scope, &scope.Status.ResourcePath, path))

	stored := &keycloakv1beta1.KeycloakClientScope{}
	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(scope), stored))
	require.Equal(t, path, stored.Status.ResourcePath)
	require.False(t, stored.Status.Ready)

	// The write at the end of the reconcile must not conflict with the patch.
	scope.Status.Ready = true
	require.NoError(t, c.Status().Update(ctx, scope))
}
