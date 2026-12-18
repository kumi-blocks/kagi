package httpapi_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys/keystest"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/httpapi"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
)

const (
	issuer   = "https://idp.kumi.test"
	audience = "kagi"
	keyRing  = "kumi-token-signing"
)

type server struct {
	t        *testing.T
	env      identitytest.Env
	key      *ecdsa.PrivateKey
	router   http.Handler
	accesses *accessLog
}

// accessLog keeps what the middleware hands to the audit trail.
type accessLog struct {
	mu       sync.Mutex
	accesses []auth.Access
}

func (l *accessLog) RecordAccess(_ context.Context, a auth.Access) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.accesses = append(l.accesses, a)
}

func (l *accessLog) listRoutes() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	routes := make([]string, 0, len(l.accesses))
	for _, a := range l.accesses {
		routes = append(routes, a.Route.OperationID)
	}
	return routes
}

type knownTenants struct{}

func (knownTenants) Resolve(_ context.Context, id ids.UUID) (tenancy.Tenant, error) {
	if id != identitytest.TenantID && id != identitytest.PlatformID {
		return tenancy.Tenant{}, errs.New(errs.TenantNotResolved, "unknown tenant")
	}
	return tenancy.Tenant{ID: id}, nil
}

type rejectingSigner struct{ *keystest.Fake }

func (rejectingSigner) Rotate(context.Context, string) (keys.SigningKeyVersion, error) {
	return keys.SigningKeyVersion{}, keys.ErrRejected
}

func newServer(t *testing.T) *server {
	t.Helper()
	fake := keystest.New()
	if err := fake.EnsureRing(context.Background(), keyRing, keys.ES256); err != nil {
		t.Fatal(err)
	}
	return newServerWith(t, fake)
}

func newServerWith(t *testing.T, signer keys.Signer) *server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := auth.NewVerifier(auth.NewStaticKeySet(jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: string(jose.ES256), Use: "sig"}), issuer, audience, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	env := identitytest.NewEnv()
	d := env.Deps
	signingKeys := command.NewSigningKeys(d, signer, env.Store, command.RotationSettings{Ring: keyRing, CertName: "cert-kumi", ActivationDelay: time.Minute})
	accesses := &accessLog{}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		Verifier: verifier, Resolver: knownTenants{}, Logger: slog.New(slog.DiscardHandler), DocsMode: httpapi.DocsProtected, AccessRecorder: accesses,
		UseCases: httpapi.UseCases{
			CreateUser: command.NewCreateUser(d), UpdateUserAccess: command.NewUpdateUserAccess(d), UnlockUser: command.NewUnlockUser(d),
			DisableUser: command.NewDisableUser(d), EnableUser: command.NewEnableUser(d), CreateProfile: command.NewCreateProfile(d), ReplaceProfile: command.NewReplaceProfile(d), DeleteProfile: command.NewDeleteProfile(d), UpdateMFAPolicy: command.NewUpdateMFAPolicy(d), ReplaceIPAllowlist: command.NewReplaceIPAllowlist(d), UpdateSystemSettings: command.NewUpdateSystemSettings(d), ResetUserMFA: command.NewResetUserMFA(d), CreateApp: command.NewCreateApp(d),
			ReplaceAppScopes: command.NewReplaceAppScopes(d), DeleteApp: command.NewDeleteApp(d), CreateAdminApp: command.NewCreateAdminApp(d),
			ApplyTenantState:       command.NewApplyTenantState(d),
			CreateIdentityProvider: command.NewCreateIdentityProvider(d), ReplaceIdentityProvider: command.NewReplaceIdentityProvider(d),
			DeleteIdentityProvider: command.NewDeleteIdentityProvider(d), SaveMessagingProvider: command.NewSaveMessagingProvider(d),
			DeleteMessagingProvider: command.NewDeleteMessagingProvider(d), TestMessagingProvider: command.NewTestMessagingProvider(d),
			UpdatePasswordRecovery: command.NewUpdatePasswordRecovery(d), UpdateBranding: command.NewUpdateBranding(d),
			UpdatePasswordPolicy: command.NewUpdatePasswordPolicy(d), SigningKeys: signingKeys,
			Queries: query.New(d.Directory, d.Audit, d.Settings.Lockout, d.Clock), Catalog: d.Catalog,
			PlatformTenantID: d.Settings.PlatformTenantID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tenantID := range []ids.UUID{identitytest.TenantID, identitytest.PlatformID} {
		if err = command.NewProvisionTenant(d).Execute(context.Background(), tenantID); err != nil {
			t.Fatal(err)
		}
	}
	seedCallers(env)
	return &server{t: t, env: env, key: key, router: recorder.Wrap(router), accesses: accesses}
}

const (
	adminSubject    = "01990000-0000-7000-8000-00000000ad01"
	operatorSubject = "01990000-0000-7000-8000-00000000ad02"
)

// seedCallers makes the test callers hold what they grant: the admin every scope of a customer tenant, the operator
// every scope of the platform.
func seedCallers(env identitytest.Env) {
	var all []string
	for _, m := range env.Deps.Catalog.ListModules(true) {
		for _, s := range m.Scopes {
			all = append(all, s.Name)
		}
	}
	tenant := env.Deps.Catalog.ComputeEffectiveScopes(nil, all, false)
	adminID, _ := ids.Parse(adminSubject)
	operatorID, _ := ids.Parse(operatorSubject)
	env.Directory.Users[adminID] = domain.User{ID: adminID, TenantID: identitytest.TenantID, Username: "admin", Enabled: true, Profiles: []string{domain.ProfileTenantAdmin}, Scopes: tenant, EffectiveScopes: tenant}
	platform := domain.NormalizeScopes(all)
	env.Directory.Users[operatorID] = domain.User{ID: operatorID, TenantID: identitytest.PlatformID, Username: "operator", Scopes: platform, EffectiveScopes: platform}
}

func (s *server) sign(tenantID ids.UUID, subject string, scopes ...string) string {
	return s.signWith(tenantID, subject, nil, scopes...)
}

// signMFA signs a token that proves the second factor (amr mfa).
func (s *server) signMFA(tenantID ids.UUID, subject string, scopes ...string) string {
	return s.signWith(tenantID, subject, map[string]any{"amr": []string{"pwd", "mfa"}}, scopes...)
}

func (s *server) signWith(tenantID ids.UUID, subject string, extra map[string]any, scopes ...string) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: s.key, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("at+jwt"))
	if err != nil {
		s.t.Fatal(err)
	}
	now := time.Now()
	claims := map[string]any{
		"iss": issuer, "aud": audience, "sub": subject, "client_id": tenantID.String() + ".console", "tid": tenantID.String(),
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "scope": strings.Join(scopes, " "),
	}
	maps.Copy(claims, extra)
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		s.t.Fatal(err)
	}
	return raw
}

type response struct {
	status int
	header http.Header
	body   map[string]any
}

func (s *server) call(method, path, body, token string) response {
	s.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	req.RemoteAddr = "10.1.2.3:5555"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	res := response{status: rec.Code, header: rec.Header()}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res.body); err != nil {
			s.t.Fatalf("%s %s: %s", method, path, rec.Body.String())
		}
	}
	return res
}

func (r response) expect(t *testing.T, status int, code string) response {
	t.Helper()
	if r.status != status || (code != "" && r.body["code"] != code) {
		t.Fatalf("status %d (want %d), body %v", r.status, status, r.body)
	}
	return r
}

var allScopes = []string{
	"kagi:users:read", "kagi:users:write", "kagi:users:status", "kagi:users:mfa", "kagi:apps:read", "kagi:apps:write", "kagi:idps:read", "kagi:idps:write",
	"kagi:audit:read", "kagi:tenants:write", "kagi:messaging:read", "kagi:messaging:write", "kagi:policies:read", "kagi:policies:write",
	"kagi:branding:read", "kagi:branding:write", "kagi:keys:read", "kagi:keys:write",
}

func TestUsersAPI(t *testing.T) {
	s := newServer(t)
	token := s.sign(identitytest.TenantID, adminSubject, allScopes...)

	s.call("POST", "/v1/users", `{"username":"maria","email":"maria@acme.test","password":"short"}`, token).expect(t, 400, "KAGI-0004")
	s.call("POST", "/v1/users", `{"username":"maria","email":"maria@acme.test","password":"correct horse battery","scopes":["kagi:roles:read"]}`, token).expect(t, 400, "KAGI-0003")
	s.call("POST", "/v1/users", `{"username":"bad name","password":"x","extra":1}`, token).expect(t, 400, "KUMI-0001")
	created := s.call("POST", "/v1/users", `{"username":"maria","display_name":"Maria","email":"maria@acme.test","password":"correct horse battery","profiles":["tenant-admin"]}`, token).expect(t, 201, "")
	userID := created.body["user_id"].(string)
	if created.body["enabled"] != true || created.body["locked"] != false || !slices.Contains(toStrings(created.body["effective_scopes"]), "kagi:users:mfa") {
		t.Fatalf("created = %v", created.body)
	}
	if _, ok := created.body["password"]; ok {
		t.Fatal("password answered")
	}

	s.call("GET", "/v1/users/"+userID, "", token).expect(t, 200, "")
	s.call("GET", "/v1/users/not-a-uuid", "", token).expect(t, 400, "KUMI-0001")
	s.call("GET", "/v1/users/"+ids.NewV7().String(), "", token).expect(t, 404, "KUMI-0005")
	list := s.call("GET", "/v1/users?limit=10", "", token).expect(t, 200, "")
	if len(list.body["data"].([]any)) != 2 || list.body["page"].(map[string]any)["has_more"] != false {
		t.Fatalf("list = %v", list.body)
	}
	s.call("GET", "/v1/users?cursor=bogus", "", token).expect(t, 400, "KUMI-0011")

	access := s.call("PUT", "/v1/users/"+userID+"/access", `{"profiles":[],"scopes":["kura:ledgers:read"]}`, token).expect(t, 200, "")
	if got := toStrings(access.body["effective_scopes"]); !slices.Equal(got, []string{"kanri:tenant:read", "kura:ledgers:read"}) {
		t.Fatalf("access = %v", got)
	}
	s.call("POST", "/v1/users/"+userID+"/unlock", "", token).expect(t, 200, "")
	selfToken := s.sign(identitytest.TenantID, userID, allScopes...)
	s.call("POST", "/v1/users/"+userID+"/mfa/reset", "", selfToken).expect(t, 403, "KAGI-0005")
	s.call("POST", "/v1/users/"+userID+"/mfa/reset", "", token).expect(t, 200, "")
	s.call("POST", "/v1/users/"+userID+"/disable", "", s.sign(identitytest.TenantID, adminSubject, "kagi:users:write")).expect(t, 403, "KUMI-0004")
	disabled := s.call("POST", "/v1/users/"+userID+"/disable", "", token).expect(t, 200, "")
	if disabled.body["enabled"] != false {
		t.Fatalf("disabled = %v", disabled.body)
	}
	if enabled := s.call("POST", "/v1/users/"+userID+"/enable", "", token).expect(t, 200, ""); enabled.body["enabled"] != true {
		t.Fatalf("enabled = %v", enabled.body)
	}
	disabled = s.call("POST", "/v1/users/"+userID+"/disable", "", token).expect(t, 200, "")

	audit := s.call("GET", "/v1/audit?limit=50", "", token).expect(t, 200, "")
	entries := audit.body["data"].([]any)
	first := entries[0].(map[string]any)
	if first["action"] != domain.ActionUserDisabled || first["origin"].(map[string]any)["ip"] != "10.1.2.3" || first["actor"].(map[string]any)["subject"] != adminSubject {
		t.Fatalf("newest audit entry = %v", first)
	}
	if audit.header.Get("Deprecation") != "true" || audit.header.Get("Link") != `</kiroku/v1/entries?source=kagi>; rel="successor-version"` {
		t.Fatalf("GET /v1/audit does not point to Kiroku: %v", audit.header)
	}
}

func TestAppsAPI(t *testing.T) {
	s := newServer(t)
	token := s.sign(identitytest.TenantID, adminSubject, allScopes...)

	created := s.call("POST", "/v1/apps", `{"name":"Ledger sync","scopes":["kura:ledgers:read","nagare:deliveries:read"]}`, token).expect(t, 201, "")
	if created.header.Get("Cache-Control") != "no-store" || created.body["client_secret"] != "secret" {
		t.Fatalf("created = %v %v", created.header, created.body)
	}
	if got := toStrings(created.body["audiences"]); !slices.Equal(got, []string{"kura", "nagare"}) {
		t.Fatalf("audiences = %v", got)
	}
	appID := created.body["app_id"].(string)

	read := s.call("GET", "/v1/apps/"+appID, "", token).expect(t, 200, "")
	if _, ok := read.body["client_secret"]; ok {
		t.Fatal("secret answered twice")
	}
	s.call("GET", "/v1/apps/console", "", token).expect(t, 400, "KUMI-0001")
	s.call("GET", "/v1/apps/admin", "", token).expect(t, 200, "")
	list := s.call("GET", "/v1/apps", "", token).expect(t, 200, "")
	if len(list.body["data"].([]any)) != 2 {
		t.Fatalf("apps = %v", list.body)
	}
	s.call("PUT", "/v1/apps/"+appID+"/scopes", `{"scopes":["nope:x:y"]}`, token).expect(t, 400, "KAGI-0003")
	s.call("PUT", "/v1/apps/"+appID+"/scopes", `{"scopes":["kura:holds:read"]}`, token).expect(t, 200, "")
	s.call("DELETE", "/v1/apps/"+appID, "", token).expect(t, 204, "")
	s.call("DELETE", "/v1/apps/"+appID, "", token).expect(t, 404, "KUMI-0005")
}

func TestIdentityProvidersAPI(t *testing.T) {
	s := newServer(t)
	token := s.sign(identitytest.TenantID, adminSubject, allScopes...)
	body := `{"name":"okta","issuer":"https://okta.test","client_id":"c","client_secret":"s","authorization_url":"https://okta.test/a","token_url":"https://okta.test/t","userinfo_url":"https://okta.test/u"}`

	s.call("POST", "/v1/identity-providers", strings.Replace(body, `"https://okta.test/t"`, `"ftp://x"`, 1), token).expect(t, 400, "KUMI-0001")
	created := s.call("POST", "/v1/identity-providers", body, token).expect(t, 201, "")
	if _, ok := created.body["client_secret"]; ok {
		t.Fatal("secret answered")
	}
	s.call("POST", "/v1/identity-providers", body, token).expect(t, 409, "KUMI-0006")
	s.call("GET", "/v1/identity-providers/okta", "", token).expect(t, 200, "")
	s.call("GET", "/v1/identity-providers/Bad_Name", "", token).expect(t, 400, "KUMI-0001")
	s.call("PUT", "/v1/identity-providers/other", body, token).expect(t, 400, "KUMI-0001")
	s.call("PUT", "/v1/identity-providers/okta", strings.Replace(body, `,"client_secret":"s"`, "", 1), token).expect(t, 200, "")
	if len(s.call("GET", "/v1/identity-providers", "", token).expect(t, 200, "").body["data"].([]any)) != 1 {
		t.Fatal("list")
	}
	s.call("DELETE", "/v1/identity-providers/okta", "", token).expect(t, 204, "")
}

func TestScopesAndAuthorization(t *testing.T) {
	s := newServer(t)
	readOnly := s.sign(identitytest.TenantID, "reader", "kagi:users:read")

	catalog := s.call("GET", "/v1/scopes", "", s.sign(identitytest.TenantID, "anyone")).expect(t, 200, "")
	if len(catalog.body["modules"].([]any)) == 0 || len(catalog.body["profiles"].([]any)) == 0 {
		t.Fatalf("catalog = %v", catalog.body)
	}
	labels := map[string]any{}
	for _, module := range catalog.body["modules"].([]any) {
		for _, scope := range module.(map[string]any)["scopes"].([]any) {
			entry := scope.(map[string]any)
			labels[entry["name"].(string)] = entry["label"]
		}
	}
	if got := labels["kura:ledgers:read"]; !reflect.DeepEqual(got, map[string]any{"en": "Ledgers", "pt": "Ledgers"}) {
		t.Fatalf("label of kura:ledgers:read = %v", got)
	}
	if got := labels["kagi:users:read"]; !reflect.DeepEqual(got, map[string]any{"en": "People", "pt": "Pessoas"}) {
		t.Fatalf("label of kagi:users:read = %v", got)
	}
	s.call("POST", "/v1/users", `{}`, readOnly).expect(t, 403, "KUMI-0004")
	s.call("GET", "/v1/users", "", "").expect(t, 401, "KUMI-0002")
	s.call("GET", "/v1/users", "", s.sign(ids.NewV7(), "x", "kagi:users:read")).expect(t, 401, "KUMI-0013")
	s.call("GET", "/v1/nothing", "", readOnly).expect(t, 404, "KUMI-0005")
}

// TestAccessRecordsNameTheOperation keeps the route of the access records of Kagi: the Kiroku names the action of an
// access after it, denials included (ADR 25).
func TestAccessRecordsNameTheOperation(t *testing.T) {
	s := newServer(t)
	readOnly := s.sign(identitytest.TenantID, "reader", "kagi:users:read")
	s.call("GET", "/v1/users", "", readOnly).expect(t, 200, "")
	s.call("POST", "/v1/users", `{}`, readOnly).expect(t, 403, "KUMI-0004")
	if routes := s.accesses.listRoutes(); !slices.Equal(routes, []string{"listUsers", "createUser"}) {
		t.Fatalf("access routes = %v", routes)
	}
}

func TestCreateTenantAdminAppAPI(t *testing.T) {
	s := newServer(t)
	body := `{"name":"Acme admin"}`
	path := "/v1/tenants/" + identitytest.TenantID.String() + "/admin-apps"

	s.call("POST", path, body, s.sign(identitytest.TenantID, "x", "kagi:tenants:write")).expect(t, 403, "KUMI-0004")
	operator := s.sign(identitytest.PlatformID, operatorSubject, "kagi:tenants:write")
	created := s.call("POST", path, body, operator).expect(t, 201, "")
	if created.header.Get("Cache-Control") != "no-store" || !slices.Contains(toStrings(created.body["scopes"]), "kagi:apps:write") {
		t.Fatalf("created = %v", created.body)
	}
	s.call("POST", "/v1/tenants/"+ids.NewV7().String()+"/admin-apps", body, operator).expect(t, 404, "KUMI-0005")
	s.call("POST", path, `{"name":""}`, operator).expect(t, 400, "KUMI-0001")
}

func TestApplyTenantStateAPI(t *testing.T) {
	s := newServer(t)
	tenant := ids.NewV7().String()
	path := "/v1/tenants/" + tenant
	operator := s.sign(identitytest.PlatformID, "kanri", "kagi:tenants:write")

	s.call("PUT", path, `{"status":"active","products":[],"version":1}`, s.sign(identitytest.TenantID, "x", "kagi:tenants:write")).expect(t, 403, "KUMI-0004")
	s.call("PUT", path, `{"status":"active","products":[],"version":1}`, s.sign(identitytest.PlatformID, "x", "kagi:users:write")).expect(t, 403, "KUMI-0004")
	s.call("PUT", path, `{"status":"deleted","products":[],"version":1}`, operator).expect(t, 400, "KUMI-0001")
	s.call("PUT", path, `{"status":"active","products":[],"version":0}`, operator).expect(t, 400, "KUMI-0001")
	s.call("PUT", "/v1/tenants/"+identitytest.PlatformID.String(), `{"status":"suspended","products":[],"version":1}`, operator).expect(t, 409, "KUMI-0006")

	applied := s.call("PUT", path, `{"status":"active","products":["nagare","kura"],"version":2}`, operator).expect(t, 200, "")
	if applied.body["tenant_id"] != tenant || applied.body["status"] != "active" || applied.body["version"] != float64(2) ||
		!slices.Equal(toStrings(applied.body["products"]), []string{"kura", "nagare"}) {
		t.Fatalf("applied = %v", applied.body)
	}
	same := s.call("PUT", path, `{"status":"suspended","products":[],"version":2}`, operator).expect(t, 200, "")
	if same.body["status"] != "active" {
		t.Fatalf("the applied version changes nothing: %v", same.body)
	}
	stale := s.call("PUT", path, `{"status":"suspended","products":[],"version":1}`, operator).expect(t, 409, "KAGI-0009")
	if stale.body["applied_version"] != float64(2) || stale.header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("stale = %v %v", stale.header, stale.body)
	}
	last := s.env.Store.Audit[len(s.env.Store.Audit)-1]
	if last.TenantID.String() != tenant || last.Actor.Subject != "kanri" || last.Actor.Channel != domain.ChannelAPI {
		t.Fatalf("the caller audits on the target tenant: %+v", last)
	}
}

func toStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		out = append(out, item.(string))
	}
	return out
}

func TestDocsSendRequestsToTheServingInstance(t *testing.T) {
	s := newServer(t)
	token := s.sign(identitytest.TenantID, "reader")
	read := func(path string) []byte {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d", path, rec.Code)
		}
		return rec.Body.Bytes()
	}
	var spec struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(read("/v1/docs/openapi.json"), &spec); err != nil {
		t.Fatal(err)
	}
	if len(spec.Servers) != 1 || spec.Servers[0].URL != "/" {
		t.Fatalf("servers %+v, want only the serving instance", spec.Servers)
	}
	if page := string(read("/v1/docs/")); !strings.Contains(page, `data-try-it-out="true"`) {
		t.Fatalf("the docs page does not send requests: %.300s", page)
	}
}

func TestProfilesAPI(t *testing.T) {
	s := newServer(t)
	token := s.signMFA(identitytest.TenantID, adminSubject, "kagi:profiles:read", "kagi:profiles:write", "kagi:users:write")

	list := s.call("GET", "/v1/profiles", "", token).expect(t, 200, "")
	var names []string
	for _, p := range list.body["data"].([]any) {
		names = append(names, p.(map[string]any)["name"].(string))
	}
	if !slices.Contains(names, "tenant-admin") || !slices.Contains(names, "viewer") || slices.Contains(names, "platform-operator") {
		t.Fatalf("profiles = %v", names)
	}

	s.call("POST", "/v1/profiles", `{"name":"ops","scopes":["kura:ledgers:read"]}`, s.sign(identitytest.TenantID, adminSubject, "kagi:profiles:write")).expect(t, 403, "KAGI-0012")
	s.call("POST", "/v1/profiles", `{"name":"viewer","scopes":["kura:ledgers:read"]}`, token).expect(t, 409, "KUMI-0006")
	s.call("POST", "/v1/profiles", `{"name":"ops","scopes":["kanri:tenants:read"]}`, token).expect(t, 403, "KAGI-0010")
	created := s.call("POST", "/v1/profiles", `{"name":"ops","description":"Operations","scopes":["kura:ledgers:read"]}`, token).expect(t, 201, "")
	if created.body["kind"] != "custom" || created.body["users_count"] != float64(0) {
		t.Fatalf("created = %v", created.body)
	}
	s.call("POST", "/v1/users", `{"username":"ana","email":"ana@acme.test","password":"correct horse battery","profiles":["ops"]}`, token).expect(t, 201, "")

	replaced := s.call("PUT", "/v1/profiles/ops", `{"scopes":["kura:accounts:read"]}`, token).expect(t, 200, "")
	if replaced.body["users_count"] != float64(1) || replaced.body["recompute_pending"] != false {
		t.Fatalf("replaced = %v", replaced.body)
	}
	got := s.call("GET", "/v1/profiles/ops", "", token).expect(t, 200, "")
	if toStrings(got.body["scopes"])[0] != "kura:accounts:read" {
		t.Fatalf("profile = %v", got.body)
	}
	s.call("GET", "/v1/profiles/platform-operator", "", token).expect(t, 404, "KUMI-0005")

	inUse := s.call("DELETE", "/v1/profiles/ops", "", token).expect(t, 409, "KAGI-0022")
	if inUse.body["users_count"] != float64(1) {
		t.Fatalf("in use = %v", inUse.body)
	}
	s.call("DELETE", "/v1/profiles/tenant-admin", "", token).expect(t, 409, "KUMI-0006")
}

func TestMFAPolicyAPI(t *testing.T) {
	s := newServer(t)
	read := s.sign(identitytest.TenantID, adminSubject, "kagi:policies:read")
	if got := s.call("GET", "/v1/mfa-policy", "", read).expect(t, 200, ""); got.body["mfa"] != "required" {
		t.Fatalf("default = %v", got.body)
	}
	s.call("PUT", "/v1/mfa-policy", `{"mfa":"optional"}`, s.sign(identitytest.TenantID, adminSubject, "kagi:policies:write")).expect(t, 403, "KAGI-0012")
	s.call("PUT", "/v1/mfa-policy", `{"mfa":"off"}`, s.signMFA(identitytest.TenantID, adminSubject, "kagi:policies:write")).expect(t, 400, "KUMI-0001")
	s.call("PUT", "/v1/mfa-policy", `{"mfa":"optional"}`, s.signMFA(identitytest.TenantID, adminSubject, "kagi:policies:write")).expect(t, 200, "")
	if got := s.call("GET", "/v1/mfa-policy", "", read).expect(t, 200, ""); got.body["mfa"] != "optional" {
		t.Fatalf("after = %v", got.body)
	}
	s.call("PUT", "/v1/mfa-policy", `{"mfa":"optional"}`, s.signMFA(identitytest.PlatformID, operatorSubject, "kagi:policies:write")).expect(t, 409, "KAGI-0023")
}

func TestIPAllowlistAPI(t *testing.T) {
	s := newServer(t)
	read := s.sign(identitytest.TenantID, adminSubject, "kagi:allowlist:read")
	write := s.signMFA(identitytest.TenantID, adminSubject, "kagi:allowlist:write")

	if got := s.call("GET", "/v1/ip-allowlist", "", read).expect(t, 200, ""); len(got.body["entries"].([]any)) != 0 {
		t.Fatalf("default = %v", got.body)
	}
	s.call("PUT", "/v1/ip-allowlist", `{"entries":[{"cidr":"10.0.0.0/4","key":"console"}]}`, write).expect(t, 400, "KUMI-0001")
	s.call("PUT", "/v1/ip-allowlist", `{"entries":[{"cidr":"203.0.113.0/24","key":"console"}]}`, read).expect(t, 403, "KUMI-0004")
	saved := s.call("PUT", "/v1/ip-allowlist", `{"entries":[{"cidr":"203.0.113.7/24","label":"office","key":"console"}]}`, write).expect(t, 200, "")
	entry := saved.body["entries"].([]any)[0].(map[string]any)
	if entry["cidr"] != "203.0.113.0/24" || entry["label"] != "office" || entry["key"] != "console" {
		t.Fatalf("saved = %v", saved.body)
	}
}
