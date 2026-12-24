package controller

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	keycloakv1beta1 "github.com/Hostzero-GmbH/keycloak-operator/api/v1beta1"
)

// unreadyParentCases are the cleanupCases that hang off a realm, plus the ones
// that reach their object through a KeycloakClient.
func unreadyParentCases(t *testing.T) []cleanupCase {
	t.Helper()
	var cases []cleanupCase
	for _, tc := range cleanupCases(t) {
		if tc.name != "realm" {
			cases = append(cases, tc)
		}
	}

	ref := &keycloakv1beta1.ResourceRef{Name: "my-app"}
	kcClient := func() []client.Object {
		return []client.Object{&keycloakv1beta1.KeycloakClient{
			ObjectMeta: metav1.ObjectMeta{Name: "my-app", Namespace: reconcileNamespace},
			Spec:       keycloakv1beta1.KeycloakClientSpec{RealmRef: &keycloakv1beta1.ResourceRef{Name: "realm"}, ClientId: strPtr("my-app")},
			Status: keycloakv1beta1.KeycloakClientStatus{
				Ready: true, ClientUUID: "client-id", ResourcePath: realmAdmin + "/clients/client-id",
			},
		}}
	}
	mapping := func(name string, role *keycloakv1beta1.RoleDefinition, roleRef *keycloakv1beta1.ResourceRef) *keycloakv1beta1.KeycloakRoleMapping {
		return &keycloakv1beta1.KeycloakRoleMapping{
			ObjectMeta: withFinalizer(metav1.ObjectMeta{Name: name}),
			Spec: keycloakv1beta1.KeycloakRoleMappingSpec{
				Subject: keycloakv1beta1.RoleMappingSubject{ServiceAccountRef: ref}, Role: role, RoleRef: roleRef,
			},
			Status: keycloakv1beta1.KeycloakRoleMappingStatus{ResourcePath: realmAdmin + "/users/sa-id/role-mappings"},
		}
	}
	newMappingR := func(h *reconcileHarness) reconcile.Reconciler {
		return &KeycloakRoleMappingReconciler{Client: h.client, Scheme: h.client.Scheme(), ClientManager: h.manager}
	}
	gets := map[string]string{
		realmAdmin + "/clients/client-id/service-account-user": `{"id":"sa-id"}`,
		realmAdmin + "/clients/client-id/roles/editor":         `{"id":"role-id","name":"editor"}`,
	}
	deletes := realmAdmin + "/users/sa-id/role-mappings/clients/client-id"

	return append(cases,
		cleanupCase{
			name: "client protocol mapper",
			object: &keycloakv1beta1.KeycloakProtocolMapper{
				ObjectMeta: withFinalizer(metav1.ObjectMeta{Name: "audience"}),
				Spec:       keycloakv1beta1.KeycloakProtocolMapperSpec{ClientRef: ref, Name: strPtr("audience"), Definition: runtime.RawExtension{Raw: []byte(`{}`)}},
				Status:     keycloakv1beta1.KeycloakProtocolMapperStatus{MapperID: "id-1", ParentType: "client", ParentID: "client-id"},
			},
			parents: kcClient(),
			newR: func(h *reconcileHarness) reconcile.Reconciler {
				return &KeycloakProtocolMapperReconciler{Client: h.client, Scheme: h.client.Scheme(), ClientManager: h.manager}
			},
			deletes: realmAdmin + "/clients/client-id/protocol-mappers/models/id-1",
		},
		cleanupCase{
			name:    "mapping of a client role to a service account",
			object:  mapping("sa-editor", &keycloakv1beta1.RoleDefinition{Name: "editor", ClientRef: ref}, nil),
			parents: kcClient(), newR: newMappingR, gets: gets, deletes: deletes,
		},
		cleanupCase{
			name:   "mapping of a referenced client role to a service account",
			object: mapping("sa-editor-ref", nil, &keycloakv1beta1.ResourceRef{Name: "editor"}),
			parents: append(kcClient(), &keycloakv1beta1.KeycloakRole{
				ObjectMeta: metav1.ObjectMeta{Name: "editor", Namespace: reconcileNamespace},
				Spec:       keycloakv1beta1.KeycloakRoleSpec{ClientRef: ref, Name: strPtr("editor")},
				Status:     keycloakv1beta1.KeycloakRoleStatus{Ready: true, RoleName: "editor", IsClientRole: true, ClientID: "client-id"},
			}),
			newR: newMappingR, gets: gets, deletes: deletes,
		},
		cleanupCase{
			name: "mapping to a group",
			object: &keycloakv1beta1.KeycloakRoleMapping{
				ObjectMeta: withFinalizer(metav1.ObjectMeta{Name: "group-viewer"}),
				Spec: keycloakv1beta1.KeycloakRoleMappingSpec{
					Subject: keycloakv1beta1.RoleMappingSubject{GroupRef: &keycloakv1beta1.ResourceRef{Name: "staff"}},
					Role:    &keycloakv1beta1.RoleDefinition{Name: "viewer"},
				},
				Status: keycloakv1beta1.KeycloakRoleMappingStatus{ResourcePath: realmAdmin + "/groups/group-id/role-mappings"},
			},
			parents: []client.Object{&keycloakv1beta1.KeycloakGroup{
				ObjectMeta: metav1.ObjectMeta{Name: "staff", Namespace: reconcileNamespace},
				Spec:       keycloakv1beta1.KeycloakGroupSpec{RealmRef: &keycloakv1beta1.ResourceRef{Name: "realm"}, Name: strPtr("staff")},
				Status:     keycloakv1beta1.KeycloakGroupStatus{Ready: true, GroupID: "group-id"},
			}},
			newR:    newMappingR,
			gets:    map[string]string{realmAdmin + "/roles/viewer": `{"id":"role-id","name":"viewer"}`},
			deletes: realmAdmin + "/groups/group-id/role-mappings/realm",
		},
	)
}

// breakParents makes the realm and every parent of tc not ready, the way a
// failed reconcile leaves them. A client also loses its UUID then.
func breakParents(t *testing.T, h *reconcileHarness, tc cleanupCase) {
	t.Helper()
	ctx := context.Background()
	realm := &keycloakv1beta1.KeycloakRealm{ObjectMeta: metav1.ObjectMeta{Name: "realm", Namespace: reconcileNamespace}}
	for _, parent := range append([]client.Object{realm}, tc.parents...) {
		setNotReady(t, h, parent)
		if _, ok := parent.(*keycloakv1beta1.KeycloakClient); ok {
			kcClient := &keycloakv1beta1.KeycloakClient{}
			require.NoError(t, h.client.Get(ctx, client.ObjectKeyFromObject(parent), kcClient))
			kcClient.Status.ClientUUID = ""
			require.NoError(t, h.client.Status().Update(ctx, kcClient))
		}
	}
}

// TestReconcile_DeleteWithUnreadyParent pins that a parent that is not ready for
// a reason of its own does not hold up the deletion of what hangs off it.
func TestReconcile_DeleteWithUnreadyParent(t *testing.T) {
	for _, tc := range unreadyParentCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			fakeKC := &cleanupKeycloak{}
			h := tc.harness(t, fakeKC)
			breakParents(t, h, tc)

			require.NoError(t, h.client.Delete(context.Background(), tc.object))
			h.reconcile(t, tc.newR(h), tc.object.GetName())

			require.False(t, tc.exists(t, h))
			require.Equal(t, []string{tc.deletes}, fakeKC.deletes)
		})
	}
}

// TestReconcile_DeleteWithUnreadyInstance pins the limit of the above: while the
// instance is not ready, Keycloak cannot be asked, and the finalizer stays.
func TestReconcile_DeleteWithUnreadyInstance(t *testing.T) {
	for _, tc := range unreadyParentCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			fakeKC := &cleanupKeycloak{}
			h := tc.harness(t, fakeKC)
			setNotReady(t, h, &keycloakv1beta1.KeycloakInstance{ObjectMeta: metav1.ObjectMeta{Name: "kci", Namespace: reconcileNamespace}})

			require.NoError(t, h.client.Delete(context.Background(), tc.object))
			h.reconcile(t, tc.newR(h), tc.object.GetName())

			require.True(t, tc.exists(t, h))
			require.Empty(t, fakeKC.deletes)
		})
	}
}

// TestReconcile_UnreadyParentStillBlocksSync pins that only a deletion gets by
// with a parent that is not ready, be it the realm or the direct parent alone.
func TestReconcile_UnreadyParentStillBlocksSync(t *testing.T) {
	for _, tc := range unreadyParentCases(t) {
		if role, ok := tc.object.(*keycloakv1beta1.KeycloakRole); ok {
			role.Spec.Definition = runtime.RawExtension{Raw: []byte(`{}`)}
		}
		realm := &keycloakv1beta1.KeycloakRealm{ObjectMeta: metav1.ObjectMeta{Name: "realm", Namespace: reconcileNamespace}}
		for what, unready := range map[string][]client.Object{"realm": {realm}, "direct parent": tc.parents} {
			if len(unready) == 0 {
				continue
			}
			t.Run(tc.name+", "+what, func(t *testing.T) {
				var requests []string
				full := (&cleanupKeycloak{gets: tc.gets}).handler()
				h := newReconcileHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasPrefix(r.URL.Path, "/admin/") {
						requests = append(requests, r.Method+" "+r.URL.Path)
					}
					full.ServeHTTP(w, r)
				}), append([]client.Object{tc.object.DeepCopyObject().(client.Object)}, tc.parents...)...)
				for _, obj := range unready {
					setNotReady(t, h, obj)
				}

				h.reconcile(t, tc.newR(h), tc.object.GetName())

				require.Empty(t, requests)
				ready, _ := readyStatus(t, h, tc.object)
				require.False(t, ready)
			})
		}
	}
}
