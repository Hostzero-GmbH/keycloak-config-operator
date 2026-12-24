package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	keycloakv1beta1 "github.com/Hostzero-GmbH/keycloak-operator/api/v1beta1"
)

// cleanupKeycloak stands in for a Keycloak that holds the objects in gets. A
// GET for anything else answers 404 and every other request succeeds, unless
// outage is set: then every admin request answers 503.
type cleanupKeycloak struct {
	outage  bool
	gets    map[string]string
	deletes []string
}

func (f *cleanupKeycloak) handler() http.Handler {
	mux := http.NewServeMux()
	handleToken(mux)
	mux.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		if f.outage {
			http.Error(w, "no available server", http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodDelete {
			f.deletes = append(f.deletes, r.URL.Path)
		}
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		body, ok := f.gets[r.URL.Path]
		if !ok {
			http.Error(w, `{"error":"Could not find object"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
	return mux
}

type cleanupCase struct {
	name string
	// object is a resource that synchronized before; parents are what it hangs
	// off.
	object  client.Object
	parents []client.Object
	newR    func(h *reconcileHarness) reconcile.Reconciler
	// gets are the lookups the deletion makes, deletes the path it deletes.
	gets    map[string]string
	deletes string
}

// cleanupCases returns every kind that deletes something in Keycloak, except
// ClusterKeycloakRealm: the harness only reconciles namespaced resources.
func cleanupCases(t *testing.T) []cleanupCase {
	t.Helper()
	realmRef := &keycloakv1beta1.ResourceRef{Name: "realm"}

	// status is what the last successful synchronization recorded, and gets and
	// deletes what the deletion then asks Keycloak for.
	extra := map[string]struct {
		status  string
		gets    map[string]string
		deletes string
	}{
		"realm": {status: `{"resourcePath":"/admin/realms/my-realm"}`, deletes: "/admin/realms/my-realm"},
		"client": {
			status:  `{"resourcePath":"` + realmAdmin + `/clients/id-1"}`,
			gets:    map[string]string{realmAdmin + "/clients": `[{"id":"id-1","clientId":"my-app"}]`},
			deletes: realmAdmin + "/clients/id-1",
		},
		"realm role": {status: `{"roleName":"viewer"}`, deletes: realmAdmin + "/roles/viewer"},
		"user":       {status: `{"userID":"id-1"}`, deletes: realmAdmin + "/users/id-1"},
		"identity provider": {
			status:  `{"resourcePath":"` + realmAdmin + `/identity-provider/instances/github"}`,
			deletes: realmAdmin + "/identity-provider/instances/github",
		},
		"identity provider mapper": {status: `{"mapperID":"id-1"}`, deletes: realmAdmin + "/identity-provider/instances/github/mappers/id-1"},
		"required action": {
			status:  `{"resourcePath":"` + realmAdmin + `/authentication/required-actions/my-action"}`,
			deletes: realmAdmin + "/authentication/required-actions/my-action",
		},
		"client scope": {
			status:  `{"resourcePath":"` + realmAdmin + `/client-scopes/id-1"}`,
			gets:    map[string]string{realmAdmin + "/client-scopes": `[{"id":"id-1","name":"groups-scope"}]`},
			deletes: realmAdmin + "/client-scopes/id-1",
		},
		"group": {status: `{"groupID":"id-1"}`, deletes: realmAdmin + "/groups/id-1"},
		"protocol mapper": {
			status:  `{"mapperID":"id-1","parentType":"clientScope","parentID":"` + fakeMapperScopeID + `"}`,
			deletes: realmAdmin + "/client-scopes/" + fakeMapperScopeID + "/protocol-mappers/models/id-1",
		},
		"organization": {status: `{"organizationID":"id-1"}`, deletes: realmAdmin + "/organizations/id-1"},
	}

	var cases []cleanupCase
	for _, lc := range lookupCases() {
		e, ok := extra[lc.name]
		require.True(t, ok, "no cleanup expectation for %s", lc.name)
		tc := cleanupCase{name: lc.name, object: lc.object(), newR: lc.newR, gets: e.gets, deletes: e.deletes}
		if lc.parents != nil {
			tc.parents = lc.parents()
		}
		if e.status != "" {
			require.NoError(t, json.Unmarshal([]byte(`{"status":`+e.status+`}`), tc.object))
		}
		cases = append(cases, tc)
	}

	return append(cases,
		cleanupCase{
			name: "client role",
			object: &keycloakv1beta1.KeycloakRole{
				ObjectMeta: withFinalizer(metav1.ObjectMeta{Name: "editor"}),
				Spec:       keycloakv1beta1.KeycloakRoleSpec{ClientRef: &keycloakv1beta1.ResourceRef{Name: "my-app"}, Name: strPtr("editor")},
				Status:     keycloakv1beta1.KeycloakRoleStatus{RoleName: "editor", IsClientRole: true, ClientID: "client-id"},
			},
			parents: []client.Object{&keycloakv1beta1.KeycloakClient{
				ObjectMeta: metav1.ObjectMeta{Name: "my-app", Namespace: reconcileNamespace},
				Spec:       keycloakv1beta1.KeycloakClientSpec{RealmRef: realmRef, ClientId: strPtr("my-app")},
				Status:     keycloakv1beta1.KeycloakClientStatus{Ready: true, ClientUUID: "client-id"},
			}},
			newR: func(h *reconcileHarness) reconcile.Reconciler {
				return &KeycloakRoleReconciler{Client: h.client, Scheme: h.client.Scheme(), ClientManager: h.manager}
			},
			deletes: realmAdmin + "/clients/client-id/roles/editor",
		},
		cleanupCase{
			name: "authentication flow",
			object: &keycloakv1beta1.KeycloakAuthenticationFlow{
				ObjectMeta: withFinalizer(metav1.ObjectMeta{Name: "my-flow"}),
				Spec:       keycloakv1beta1.KeycloakAuthenticationFlowSpec{RealmRef: realmRef, Alias: "my-flow", ProviderId: "basic-flow"},
				Status:     keycloakv1beta1.KeycloakAuthenticationFlowStatus{FlowID: "id-1"},
			},
			newR: func(h *reconcileHarness) reconcile.Reconciler {
				return &KeycloakAuthenticationFlowReconciler{Client: h.client, Scheme: h.client.Scheme(), ClientManager: h.manager}
			},
			deletes: realmAdmin + "/authentication/flows/id-1",
		},
		cleanupCase{
			name: "component",
			object: &keycloakv1beta1.KeycloakComponent{
				ObjectMeta: withFinalizer(metav1.ObjectMeta{Name: "my-ldap"}),
				Spec: keycloakv1beta1.KeycloakComponentSpec{
					RealmRef: realmRef, Name: strPtr("my-ldap"),
					Definition: runtime.RawExtension{Raw: []byte(`{"providerType":"org.keycloak.storage.UserStorageProvider","providerId":"ldap"}`)},
				},
				Status: keycloakv1beta1.KeycloakComponentStatus{ComponentID: "id-1"},
			},
			newR: func(h *reconcileHarness) reconcile.Reconciler {
				return &KeycloakComponentReconciler{Client: h.client, Scheme: h.client.Scheme(), ClientManager: h.manager}
			},
			deletes: realmAdmin + "/components/id-1",
		},
		cleanupCase{
			name: "realm localization",
			object: &keycloakv1beta1.KeycloakRealmLocalization{
				ObjectMeta: withFinalizer(metav1.ObjectMeta{Name: "german"}),
				Spec:       keycloakv1beta1.KeycloakRealmLocalizationSpec{RealmRef: realmRef, Locale: strPtr("de")},
				Status:     keycloakv1beta1.KeycloakRealmLocalizationStatus{ResourcePath: realmAdmin + "/localization/de"},
			},
			newR: func(h *reconcileHarness) reconcile.Reconciler {
				return &KeycloakRealmLocalizationReconciler{Client: h.client, Scheme: h.client.Scheme(), ClientManager: h.manager}
			},
			deletes: realmAdmin + "/localization/de",
		},
		cleanupCase{
			name: "role mapping",
			object: &keycloakv1beta1.KeycloakRoleMapping{
				ObjectMeta: withFinalizer(metav1.ObjectMeta{Name: "alice-viewer"}),
				Spec: keycloakv1beta1.KeycloakRoleMappingSpec{
					Subject: keycloakv1beta1.RoleMappingSubject{UserRef: &keycloakv1beta1.ResourceRef{Name: "alice"}},
					Role:    &keycloakv1beta1.RoleDefinition{Name: "viewer"},
				},
				Status: keycloakv1beta1.KeycloakRoleMappingStatus{ResourcePath: realmAdmin + "/users/alice-id/role-mappings"},
			},
			parents: []client.Object{&keycloakv1beta1.KeycloakUser{
				ObjectMeta: metav1.ObjectMeta{Name: "alice", Namespace: reconcileNamespace},
				Spec:       keycloakv1beta1.KeycloakUserSpec{RealmRef: realmRef, Username: strPtr("alice")},
				Status:     keycloakv1beta1.KeycloakUserStatus{Ready: true, UserID: "alice-id"},
			}},
			newR: func(h *reconcileHarness) reconcile.Reconciler {
				return &KeycloakRoleMappingReconciler{Client: h.client, Scheme: h.client.Scheme(), ClientManager: h.manager}
			},
			gets:    map[string]string{realmAdmin + "/roles/viewer": `{"id":"role-id","name":"viewer"}`},
			deletes: realmAdmin + "/users/alice-id/role-mappings/realm",
		},
	)
}

func (tc cleanupCase) harness(t *testing.T, fakeKC *cleanupKeycloak) *reconcileHarness {
	t.Helper()
	fakeKC.gets = tc.gets
	return newReconcileHarness(t, fakeKC.handler(), append([]client.Object{tc.object}, tc.parents...)...)
}

func (tc cleanupCase) exists(t *testing.T, h *reconcileHarness) bool {
	t.Helper()
	obj, ok := tc.object.DeepCopyObject().(client.Object)
	require.True(t, ok)
	err := h.client.Get(context.Background(), client.ObjectKeyFromObject(obj), obj)
	if apierrors.IsNotFound(err) {
		return false
	}
	require.NoError(t, err)
	return true
}

// TestReconcile_FailedDeleteKeepsFinalizer pins that a resource outlives a
// Keycloak outage. A reconcile that fails before the deletion must not lose the
// ID the deletion needs, the failed deletion keeps the finalizer and says so in
// the status, and once Keycloak is back the object is deleted.
func TestReconcile_FailedDeleteKeepsFinalizer(t *testing.T) {
	for _, tc := range cleanupCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			fakeKC := &cleanupKeycloak{outage: true}
			h := tc.harness(t, fakeKC)
			r := tc.newR(h)
			name := tc.object.GetName()

			h.reconcile(t, r, name)
			require.NoError(t, h.client.Delete(context.Background(), tc.object))
			h.reconcile(t, r, name)

			require.True(t, tc.exists(t, h), "the finalizer must stay while the deletion fails")
			ready, reason := readyStatus(t, h, tc.object)
			require.False(t, ready)
			require.Equal(t, DeleteFailedReason, reason)

			fakeKC.outage = false
			h.reconcile(t, r, name)
			require.False(t, tc.exists(t, h), "the finalizer must go once the deletion succeeds")
			require.Equal(t, []string{tc.deletes}, fakeKC.deletes)
		})
	}
}

// TestReconcile_DeleteWithoutInstance pins that a resource can still be deleted
// when its instance, or the credentials Secret of the instance, is gone, so that
// deleting a namespace never hangs. By then the controllers above it have
// usually noticed, so neither the instance nor any parent is ready any more.
func TestReconcile_DeleteWithoutInstance(t *testing.T) {
	meta := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: reconcileNamespace}
	}
	for what, gone := range map[string]client.Object{
		"instance": &keycloakv1beta1.KeycloakInstance{ObjectMeta: meta("kci")},
		"secret":   &corev1.Secret{ObjectMeta: meta("admin")},
	} {
		for _, tc := range cleanupCases(t) {
			t.Run(what+" of "+tc.name, func(t *testing.T) {
				fakeKC := &cleanupKeycloak{}
				h := tc.harness(t, fakeKC)
				ctx := context.Background()

				ancestors := append([]client.Object{
					&keycloakv1beta1.KeycloakInstance{ObjectMeta: meta("kci")},
					&keycloakv1beta1.KeycloakRealm{ObjectMeta: meta("realm")},
				}, tc.parents...)
				for _, obj := range ancestors {
					setNotReady(t, h, obj)
				}
				require.NoError(t, h.client.Delete(ctx, gone.DeepCopyObject().(client.Object)))
				require.NoError(t, h.client.Delete(ctx, tc.object))
				h.reconcile(t, tc.newR(h), tc.object.GetName())

				require.False(t, tc.exists(t, h))
				require.Empty(t, fakeKC.deletes)
			})
		}
	}
}

// setNotReady clears status.ready of obj in the fake client.
func setNotReady(t *testing.T, h *reconcileHarness, obj client.Object) {
	t.Helper()
	ctx := context.Background()
	got, ok := obj.DeepCopyObject().(client.Object)
	require.True(t, ok)
	require.NoError(t, h.client.Get(ctx, client.ObjectKeyFromObject(obj), got))
	reflect.ValueOf(got).Elem().FieldByName("Status").FieldByName("Ready").SetBool(false)
	require.NoError(t, h.client.Status().Update(ctx, got))
}

// TestReconcile_DeleteBehindMissingRoute pins that the 404 of an ingress that
// has no route to Keycloak is not taken for Keycloak's answer.
func TestReconcile_DeleteBehindMissingRoute(t *testing.T) {
	for _, tc := range cleanupCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux() // answers "404 page not found", like Traefik
			handleToken(mux)
			h := newReconcileHarness(t, mux, append([]client.Object{tc.object}, tc.parents...)...)

			require.NoError(t, h.client.Delete(context.Background(), tc.object))
			h.reconcile(t, tc.newR(h), tc.object.GetName())

			require.True(t, tc.exists(t, h))
			_, reason := readyStatus(t, h, tc.object)
			require.Equal(t, DeleteFailedReason, reason)
		})
	}
}

// TestReconcile_DeleteFromRejectedNamespace pins what the documentation of
// spec.allowedNamespaces promises: after its namespace was removed from the
// list, a resource can be deleted and its object stays in Keycloak.
func TestReconcile_DeleteFromRejectedNamespace(t *testing.T) {
	group := newGroupFixture(`{}`)
	group.Spec.RealmRef = nil
	group.Spec.ClusterRealmRef = &keycloakv1beta1.ClusterResourceRef{Name: "shared"}
	group.Status.GroupID = "id-1"
	tc := cleanupCase{object: group, parents: []client.Object{&keycloakv1beta1.ClusterKeycloakRealm{
		ObjectMeta: metav1.ObjectMeta{Name: "shared"},
		Spec:       keycloakv1beta1.ClusterKeycloakRealmSpec{AllowedNamespaces: &[]string{"other"}},
		Status:     keycloakv1beta1.ClusterKeycloakRealmStatus{Ready: true, RealmName: reconcileRealmName},
	}}}
	fakeKC := &cleanupKeycloak{}
	h := tc.harness(t, fakeKC)

	require.NoError(t, h.client.Delete(context.Background(), group))
	h.reconcile(t, &KeycloakGroupReconciler{Client: h.client, Scheme: h.client.Scheme(), ClientManager: h.manager}, group.Name)
	require.False(t, tc.exists(t, h))
	require.Empty(t, fakeKC.deletes)
}

// TestReconcile_DeleteOfAbsentObject pins that an object Keycloak no longer has
// does not hold up the deletion.
func TestReconcile_DeleteOfAbsentObject(t *testing.T) {
	for _, tc := range cleanupCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			tc.gets = map[string]string{
				realmAdmin + "/clients":       `[]`,
				realmAdmin + "/client-scopes": `[]`,
			}
			srv := (&cleanupKeycloak{gets: tc.gets}).handler()
			h := newReconcileHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					http.Error(w, `{"error":"Could not find object"}`, http.StatusNotFound)
					return
				}
				srv.ServeHTTP(w, r)
			}), append([]client.Object{tc.object}, tc.parents...)...)

			require.NoError(t, h.client.Delete(context.Background(), tc.object))
			h.reconcile(t, tc.newR(h), tc.object.GetName())
			require.False(t, tc.exists(t, h))
		})
	}
}

// TestReconcile_DeleteRoleMappingWithoutServiceAccount pins that a role mapping
// can be deleted after its client's service account was disabled. Keycloak
// answers that lookup with a 400.
func TestReconcile_DeleteRoleMappingWithoutServiceAccount(t *testing.T) {
	mapping := &keycloakv1beta1.KeycloakRoleMapping{
		ObjectMeta: withFinalizer(metav1.ObjectMeta{Name: "sa-viewer"}),
		Spec: keycloakv1beta1.KeycloakRoleMappingSpec{
			Subject: keycloakv1beta1.RoleMappingSubject{ServiceAccountRef: &keycloakv1beta1.ResourceRef{Name: "my-app"}},
			Role:    &keycloakv1beta1.RoleDefinition{Name: "viewer"},
		},
		Status: keycloakv1beta1.KeycloakRoleMappingStatus{ResourcePath: realmAdmin + "/users/sa-id/role-mappings"},
	}
	kcClient := &keycloakv1beta1.KeycloakClient{
		ObjectMeta: metav1.ObjectMeta{Name: "my-app", Namespace: reconcileNamespace},
		Spec:       keycloakv1beta1.KeycloakClientSpec{RealmRef: &keycloakv1beta1.ResourceRef{Name: "realm"}, ClientId: strPtr("my-app")},
		Status:     keycloakv1beta1.KeycloakClientStatus{Ready: true, ClientUUID: "client-id"},
	}
	mux := http.NewServeMux()
	handleToken(mux)
	mux.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		require.True(t, strings.HasSuffix(r.URL.Path, "/service-account-user"), r.URL.Path)
		http.Error(w, `{"error":"Service account not enabled for the client 'my-app'"}`, http.StatusBadRequest)
	})
	h := newReconcileHarness(t, mux, mapping, kcClient)

	require.NoError(t, h.client.Delete(context.Background(), mapping))
	h.reconcile(t, &KeycloakRoleMappingReconciler{Client: h.client, Scheme: h.client.Scheme(), ClientManager: h.manager}, mapping.Name)
	require.False(t, cleanupCase{object: mapping}.exists(t, h))
}

// TestReconcile_DeleteIdentityProviderWithTokenExchange pins that the
// token-exchange policy is deleted along with its identity provider: a failure
// keeps the finalizer, and a policy that is already gone does not.
func TestReconcile_DeleteIdentityProviderWithTokenExchange(t *testing.T) {
	const policyPath = realmAdmin + "/clients/rm-id/authz/resource-server/policy/policy-id"
	const idpPath = realmAdmin + "/identity-provider/instances/github"

	for name, tc := range map[string]struct {
		policyStatus int
		deleted      bool
	}{
		"policy deleted":      {policyStatus: http.StatusNoContent, deleted: true},
		"policy already gone": {policyStatus: http.StatusNotFound, deleted: true},
		"policy fails":        {policyStatus: http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			idp := &keycloakv1beta1.KeycloakIdentityProvider{
				ObjectMeta: withFinalizer(metav1.ObjectMeta{Name: "github"}),
				Spec:       keycloakv1beta1.KeycloakIdentityProviderSpec{RealmRef: &keycloakv1beta1.ResourceRef{Name: "realm"}, Alias: strPtr("github")},
				Status: keycloakv1beta1.KeycloakIdentityProviderStatus{
					ResourcePath:  idpPath,
					TokenExchange: &keycloakv1beta1.IDPTokenExchangeStatus{PolicyID: "policy-id"},
				},
			}
			fakeKC := &cleanupKeycloak{gets: map[string]string{
				realmAdmin + "/clients": `[{"id":"rm-id","clientId":"realm-management"}]`,
			}}
			mux := http.NewServeMux()
			mux.Handle("/", fakeKC.handler())
			mux.HandleFunc(policyPath, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.policyStatus) // Keycloak sends no body here
			})
			h := newReconcileHarness(t, mux, idp)

			require.NoError(t, h.client.Delete(context.Background(), idp))
			h.reconcile(t, &KeycloakIdentityProviderReconciler{Client: h.client, Scheme: h.client.Scheme(), ClientManager: h.manager}, idp.Name)

			require.Equal(t, !tc.deleted, cleanupCase{object: idp}.exists(t, h))
			if tc.deleted {
				require.Equal(t, []string{idpPath}, fakeKC.deletes)
			} else {
				require.Empty(t, fakeKC.deletes, "the identity provider must outlive its policy")
			}
		})
	}
}

// TestReconcile_DeleteOfNeverSynchronized pins that a resource that never
// synchronized leaves Keycloak alone, even if Keycloak holds an object of the
// same name: someone else made that one. It needs no Keycloak to go away either.
func TestReconcile_DeleteOfNeverSynchronized(t *testing.T) {
	for _, outage := range []bool{false, true} {
		for _, tc := range cleanupCases(t) {
			t.Run(fmt.Sprintf("%s, outage %t", tc.name, outage), func(t *testing.T) {
				reflect.ValueOf(tc.object).Elem().FieldByName("Status").SetZero()
				fakeKC := &cleanupKeycloak{outage: outage}
				h := tc.harness(t, fakeKC)

				require.NoError(t, h.client.Delete(context.Background(), tc.object))
				h.reconcile(t, tc.newR(h), tc.object.GetName())

				require.False(t, tc.exists(t, h))
				require.Empty(t, fakeKC.deletes)
			})
		}
	}
}

// TestReconcile_DeleteOfClusterRealm covers the two tests above for the one kind
// cleanupCases leaves out.
func TestReconcile_DeleteOfClusterRealm(t *testing.T) {
	for name, tc := range map[string]struct {
		resourcePath string
		deletes      []string
	}{
		"synchronized":       {resourcePath: "/admin/realms/shared", deletes: []string{"/admin/realms/shared"}},
		"never synchronized": {},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			realm := &keycloakv1beta1.ClusterKeycloakRealm{
				ObjectMeta: metav1.ObjectMeta{Name: "shared", Finalizers: []string{FinalizerName}},
				Spec: keycloakv1beta1.ClusterKeycloakRealmSpec{
					InstanceRef: &keycloakv1beta1.NamespacedRef{Name: "kci", Namespace: reconcileNamespace},
					RealmName:   strPtr("shared"),
				},
				Status: keycloakv1beta1.ClusterKeycloakRealmStatus{ResourcePath: tc.resourcePath},
			}
			fakeKC := &cleanupKeycloak{}
			h := newReconcileHarness(t, fakeKC.handler(), realm)
			r := &ClusterKeycloakRealmReconciler{Client: h.client, Scheme: h.client.Scheme(), ClientManager: h.manager}

			require.NoError(t, h.client.Delete(ctx, realm))
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(realm)})
			require.NoError(t, err)

			require.True(t, apierrors.IsNotFound(h.client.Get(ctx, client.ObjectKeyFromObject(realm), realm)))
			require.Equal(t, tc.deletes, fakeKC.deletes)
		})
	}
}

// firstSyncKeycloak has nothing until the first write. From then on it holds the
// objects in gets; onCreate runs before that write is answered, and every later
// write fails while failWrites is set.
type firstSyncKeycloak struct {
	cleanupKeycloak
	created    bool
	onCreate   func()
	failWrites bool
}

func (f *firstSyncKeycloak) handler() http.Handler {
	full := f.cleanupKeycloak.handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !strings.HasPrefix(r.URL.Path, "/admin/") || (r.Method == http.MethodGet && f.created):
			full.ServeHTTP(w, r)
		case r.Method == http.MethodGet:
			switch {
			case strings.HasSuffix(r.URL.Path, "/clients"), strings.HasSuffix(r.URL.Path, "/client-scopes"):
				writeUserJSON(w, []interface{}{})
			case strings.HasSuffix(r.URL.Path, "/roles/viewer"): // the role to map exists already
				full.ServeHTTP(w, r)
			default:
				http.Error(w, `{"error":"Could not find object"}`, http.StatusNotFound)
			}
		case !f.created:
			f.created = true
			if f.onCreate != nil {
				f.onCreate()
			}
			w.Header().Set("Location", r.URL.Path+"/id-1")
			w.WriteHeader(http.StatusCreated)
		case f.failWrites:
			http.Error(w, `{"error":"unknown_error"}`, http.StatusBadRequest) // a 5xx would be retried
		default:
			full.ServeHTTP(w, r)
		}
	})
}

// foundByNameCases are the cleanupCases of the kinds that a deletion finds by
// name, without the status of an earlier synchronization.
func foundByNameCases(t *testing.T) []cleanupCase {
	t.Helper()
	var cases []cleanupCase
	for _, tc := range cleanupCases(t) {
		switch tc.name {
		case "realm", "client", "client scope", "identity provider", "required action", "role mapping":
			reflect.ValueOf(tc.object).Elem().FieldByName("Status").SetZero()
			cases = append(cases, tc)
		}
	}
	require.Len(t, cases, 6)
	return cases
}

// TestReconcile_DeleteDuringFirstSync pins that a resource deleted while its
// first reconcile is creating the object still takes the object with it.
func TestReconcile_DeleteDuringFirstSync(t *testing.T) {
	for _, tc := range foundByNameCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			fakeKC := &firstSyncKeycloak{cleanupKeycloak: cleanupKeycloak{gets: tc.gets}}
			h := newReconcileHarness(t, fakeKC.handler(), append([]client.Object{tc.object}, tc.parents...)...)
			fakeKC.onCreate = func() { require.NoError(t, h.client.Delete(ctx, tc.object)) }
			r := tc.newR(h)
			req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(tc.object)}

			// The status write at the end may run into a conflict; the
			// controller then simply reconciles again.
			if _, err := r.Reconcile(ctx, req); err != nil {
				require.True(t, apierrors.IsConflict(err), err)
			}
			require.True(t, fakeKC.created)
			h.reconcile(t, r, tc.object.GetName())

			require.False(t, tc.exists(t, h))
			require.Equal(t, []string{tc.deletes}, fakeKC.deletes)
		})
	}
}

// TestReconcile_DeleteAfterIncompleteSync pins that a resource whose object was
// created, but never became ready because a later step failed, still takes the
// object with it.
func TestReconcile_DeleteAfterIncompleteSync(t *testing.T) {
	for _, tc := range foundByNameCases(t) {
		switch obj := tc.object.(type) {
		case *keycloakv1beta1.KeycloakRequiredAction: // registered, then configured
		case *keycloakv1beta1.KeycloakClient:
			obj.Spec.DefaultClientScopes = &[]string{"groups-scope"}
			tc.gets[realmAdmin+"/client-scopes"] = `[{"id":"scope-1","name":"groups-scope"}]`
			tc.gets[realmAdmin+"/clients/id-1/default-client-scopes"] = `[]`
		default:
			continue // nothing follows the create
		}
		t.Run(tc.name, func(t *testing.T) {
			fakeKC := &firstSyncKeycloak{cleanupKeycloak: cleanupKeycloak{gets: tc.gets}, failWrites: true}
			h := newReconcileHarness(t, fakeKC.handler(), append([]client.Object{tc.object}, tc.parents...)...)
			r := tc.newR(h)

			h.reconcile(t, r, tc.object.GetName())
			ready, _ := readyStatus(t, h, tc.object)
			require.False(t, ready)

			fakeKC.failWrites = false
			require.NoError(t, h.client.Delete(context.Background(), tc.object))
			h.reconcile(t, r, tc.object.GetName())
			require.False(t, tc.exists(t, h))
			require.Equal(t, []string{tc.deletes}, fakeKC.deletes)
		})
	}
}
