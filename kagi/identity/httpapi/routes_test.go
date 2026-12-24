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
	"github.com/kumi-blocks/libs/kumi-storage/go/storage/storagetest"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"
	"go.yaml.in/yaml/v3"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/directory"
	"github.com/kumi-blocks/kagi/kagi/identity/adapters/objectstore"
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
	logos    *storagetest.Fake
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
	bucket, logos := storagetest.NewBucket(t, storagetest.BucketOptions{Encryption: true})
	store, err := objectstore.NewLogoStore(bucket)
	if err != nil {
		t.Fatal(err)
	}
	s := buildServer(t, signer, store)
	s.logos = logos
	return s
}

// newServerWithoutLogos is an installation without KAGI_BRANDING_BUCKET.
func newServerWithoutLogos(t *testing.T) *server {
	t.Helper()
	fake := keystest.New()
	if err := fake.EnsureRing(context.Background(), keyRing, keys.ES256); err != nil {
		t.Fatal(err)
	}
	return buildServer(t, fake, nil)
}

func buildServer(t *testing.T, signer keys.Signer, logos domain.LogoStore) *server {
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
	env.ConnectKura("mamori:decisions:write")
	d := env.Deps
	d.Discovery = directory.NewIssuerDiscovery(true)
	if logos != nil {
		d.Logos = logos
	}
	signingKeys := command.NewSigningKeys(d, signer, env.Store, command.RotationSettings{Ring: keyRing, CertName: "cert-kumi", ActivationDelay: time.Minute})
	accesses := &accessLog{}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		Installation: auth.InstallationSaaS,
		Verifier:     verifier, Resolver: knownTenants{}, Logger: slog.New(slog.DiscardHandler), DocsMode: httpapi.DocsProtected, AccessRecorder: accesses,
		UseCases: httpapi.UseCases{
			CreateUser: command.NewCreateUser(d), UpdateUserAccess: command.NewUpdateUserAccess(d), UnlockUser: command.NewUnlockUser(d),
			DisableUser: command.NewDisableUser(d), EnableUser: command.NewEnableUser(d), CreateProfile: command.NewCreateProfile(d), ReplaceProfile: command.NewReplaceProfile(d), DeleteProfile: command.NewDeleteProfile(d), UpdateMFAPolicy: command.NewUpdateMFAPolicy(d), ReplaceIPAllowlist: command.NewReplaceIPAllowlist(d), UpdateSystemSettings: command.NewUpdateSystemSettings(d), ResetUserMFA: command.NewResetUserMFA(d), CreateApp: command.NewCreateApp(d),
			ReplaceAppScopes: command.NewReplaceAppScopes(d), DeleteApp: command.NewDeleteApp(d),
			CreateConnection: command.NewCreateConnection(d), DeleteConnection: command.NewDeleteConnection(d),
			Connections:     query.NewConnections(d.Directory, d.Catalog, d.Settings.Services),
			RotateAppSecret: command.NewRotateAppSecret(d), EndPreviousAppSecret: command.NewEndPreviousAppSecret(d),
			ApplyTenantState:       command.NewApplyTenantState(d),
			CreateIdentityProvider: command.NewCreateIdentityProvider(d), ReplaceIdentityProvider: command.NewReplaceIdentityProvider(d),
			DeleteIdentityProvider: command.NewDeleteIdentityProvider(d), SaveMessagingProvider: command.NewSaveMessagingProvider(d),
			DeleteMessagingProvider: command.NewDeleteMessagingProvider(d), TestMessagingProvider: command.NewTestMessagingProvider(d),
			UpdatePasswordRecovery: command.NewUpdatePasswordRecovery(d), UpdateBranding: command.NewUpdateBranding(d),
			ReplaceLogo: command.NewReplaceLogo(d), DeleteLogo: command.NewDeleteLogo(d), Logos: query.NewLogos(d.Directory, d.Logos),
			UpdatePasswordPolicy: command.NewUpdatePasswordPolicy(d), SigningKeys: signingKeys,
			ClaimIdentityDomain: command.NewClaimIdentityDomain(d), VerifyIdentityDomain: command.NewVerifyIdentityDomain(d),
			DeleteIdentityDomain: command.NewDeleteIdentityDomain(d), ReleaseTenantDomain: command.NewReleaseTenantDomain(d),
			InviteFirstAdmin: command.NewInviteFirstAdmin(d), ConfirmInvitation: command.NewConfirmInvitation(d), ConfirmOperator: command.NewConfirmOperator(d),
			SaveRecoveryContact: command.NewSaveRecoveryContact(d), DeleteRecoveryContact: command.NewDeleteRecoveryContact(d), StartRecovery: command.NewStartRecovery(d),
			CancelRecovery: command.NewCancelRecovery(d), AcceptRecovery: command.NewAcceptRecovery(d),
			Recoveries:       query.NewRecoveries(d.Tenants, d.Recoveries, d.Directory, d.Settings.HasRecovery, d.Clock),
			Operators:        query.NewOperators(d.Directory, d.Operators, d.Catalog, !d.Settings.SecondOperatorOff, d.Clock),
			ResendInvitation: command.NewResendInvitation(d), CancelInvitation: command.NewCancelInvitation(d),
			Invitations: query.NewInvitations(d.Tenants, d.Invitations, d.Settings.IsPlatform, d.Clock), UpdateUserBreakGlass: command.NewUpdateUserBreakGlass(d),
			UnlinkFederatedIdentity: command.NewUnlinkFederatedIdentity(d), UpdateSignInPolicy: command.NewUpdateSignInPolicy(d),
			Domains: query.NewDomains(d.Domains),
			Queries: query.New(d.Directory, d.FederatedIdentities, d.Audit, d.Settings.Lockout, d.Clock), Catalog: d.Catalog,
			IsPlatform: d.Settings.IsPlatform, ProviderRedirectURI: providerRedirectURI,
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

// signMFA signs a token that proves a recent second factor (amr mfa and auth_time).
func (s *server) signMFA(tenantID ids.UUID, subject string, scopes ...string) string {
	return s.signWith(tenantID, subject, map[string]any{"amr": []string{"pwd", "mfa"}, "auth_time": time.Now().Unix()}, scopes...)
}

// signApp signs a client credentials token: the subject of an app is its client id.
func (s *server) signApp(tenantID ids.UUID, appID string, scopes ...string) string {
	return s.signClient(tenantID, appID, auth.CallerApp, scopes...)
}

func (s *server) signKanri(scopes ...string) string {
	return s.signClient(identitytest.PlatformID, domain.ServiceKanri, "service:kanri", scopes...)
}

func (s *server) signClient(tenantID ids.UUID, appID string, caller auth.Caller, scopes ...string) string {
	clientID := tenantID.String() + "." + appID
	return s.signWith(tenantID, clientID, map[string]any{"client_id": clientID, auth.CallerClaim: caller}, scopes...)
}

func (s *server) signWith(tenantID ids.UUID, subject string, extra map[string]any, scopes ...string) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: s.key, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("at+jwt"))
	if err != nil {
		s.t.Fatal(err)
	}
	now := time.Now()
	caller := auth.CallerPerson
	if tenantID == identitytest.PlatformID {
		caller = auth.CallerOperator
	}
	claims := map[string]any{
		auth.CallerClaim: caller,
		"iss":            issuer, "aud": audience, "sub": subject, "client_id": tenantID.String() + ".console", "tid": tenantID.String(),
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
	"kagi:audit:read", "kagi:messaging:read", "kagi:messaging:write", "kagi:policies:read", "kagi:policies:write",
	"kagi:branding:write", "kagi:keys:read", "kagi:keys:write",
}

func TestUsersAPI(t *testing.T) {
	s := newServer(t)
	token := s.signMFA(identitytest.TenantID, adminSubject, allScopes...)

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
	selfToken := s.signMFA(identitytest.TenantID, userID, allScopes...)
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
	s.call("POST", "/v1/users/"+userID+"/disable", "", token).expect(t, 200, "")

	audit := s.call("GET", "/v1/audit?limit=50", "", token).expect(t, 200, "")
	entries := audit.body["data"].([]any)
	first := entries[0].(map[string]any)
	if first["action"] != domain.ActionUserDisabled || first["origin"].(map[string]any)["ip"] != "10.1.2.3" || first["actor"].(map[string]any)["subject"] != adminSubject {
		t.Fatalf("newest audit entry = %v", first)
	}
}

func TestAppsAPI(t *testing.T) {
	s := newServer(t)
	token := s.signMFA(identitytest.TenantID, adminSubject, allScopes...)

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
	list := s.call("GET", "/v1/apps", "", token).expect(t, 200, "")
	if len(list.body["data"].([]any)) != 1 {
		t.Fatalf("apps = %v", list.body)
	}
	s.call("PUT", "/v1/apps/"+appID+"/scopes", `{"scopes":["nope:x:y"]}`, token).expect(t, 400, "KAGI-0003")
	s.call("PUT", "/v1/apps/"+appID+"/scopes", `{"scopes":["kura:holds:read"]}`, token).expect(t, 200, "")
	rotated := s.call("POST", "/v1/apps/"+appID+"/secret/rotate", "", token).expect(t, 200, "")
	if rotated.header.Get("Cache-Control") != "no-store" || rotated.body["client_secret"] != "secret" || rotated.body["previous_secret_expires_at"] == nil {
		t.Fatalf("rotated = %v %v", rotated.header, rotated.body)
	}
	if read = s.call("GET", "/v1/apps/"+appID, "", token).expect(t, 200, ""); read.body["previous_secret_expires_at"] != rotated.body["previous_secret_expires_at"] || read.body["client_secret"] != nil {
		t.Fatalf("read = %v", read.body)
	}
	s.call("DELETE", "/v1/apps/"+appID+"/secret/previous", "", token).expect(t, 204, "")
	if read = s.call("GET", "/v1/apps/"+appID, "", token).expect(t, 200, ""); read.body["previous_secret_expires_at"] != nil {
		t.Fatalf("read = %v", read.body)
	}
	s.call("POST", "/v1/apps/"+appID+"/secret/rotate", `{"overlap_seconds":604801}`, token).expect(t, 400, "KUMI-0001")
	s.call("DELETE", "/v1/apps/"+appID, "", token).expect(t, 204, "")
	s.call("DELETE", "/v1/apps/"+appID, "", token).expect(t, 404, "KUMI-0005")
}

const providerRedirectURI = "https://auth.kumi.test/callback"

// startOIDCIssuer serves the discovery document of an OpenID provider; issuer is what it answers as its issuer, its
// own URL when empty.
func startOIDCIssuer(t *testing.T, issuer string) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		answered := issuer
		if answered == "" {
			answered = server.URL
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": answered, "authorization_endpoint": server.URL + "/authorize",
			"token_endpoint": server.URL + "/token", "userinfo_endpoint": server.URL + "/userinfo", "jwks_uri": server.URL + "/jwks",
		})
	}))
	t.Cleanup(server.Close)
	return server
}

func TestIdentityProviderTypesListTheirFields(t *testing.T) {
	s := newServer(t)
	types := s.call("GET", "/v1/identity-provider-types", "", s.sign(identitytest.TenantID, "reader", "kagi:idps:read")).expect(t, 200, "")
	fields := map[string][]string{}
	for _, item := range types.body["data"].([]any) {
		entry := item.(map[string]any)
		for _, f := range entry["fields"].([]any) {
			field := f.(map[string]any)
			name := field["name"].(string)
			if field["required"] == true {
				name += "*"
			}
			fields[entry["type"].(string)] = append(fields[entry["type"].(string)], name)
		}
	}
	want := map[string][]string{
		"oidc": {"issuer*", "client_id*", "client_secret*"}, "google": {"client_id*", "client_secret*"},
		"microsoft": {"client_id*", "client_secret*", "directory_id*"},
	}
	if !reflect.DeepEqual(fields, want) || types.body["redirect_uri"] != providerRedirectURI {
		t.Fatalf("fields = %v, redirect = %v", fields, types.body["redirect_uri"])
	}
	s.call("GET", "/v1/identity-provider-types", "", s.sign(identitytest.TenantID, "nobody")).expect(t, 403, "KUMI-0004")
}

func TestOIDCProviderKeepsTheEndpointsOfItsIssuersDiscovery(t *testing.T) {
	s := newServer(t)
	token := s.signMFA(identitytest.TenantID, adminSubject, allScopes...)
	issuer := startOIDCIssuer(t, "")
	body := `{"name":"okta","type":"oidc","issuer":"` + issuer.URL + `","client_id":"c","client_secret":"s"}`

	s.call("POST", "/v1/identity-providers", strings.Replace(body, issuer.URL, "ftp://x", 1), token).expect(t, 400, "KUMI-0001")
	s.call("POST", "/v1/identity-providers", strings.Replace(body, `"type":"oidc"`, `"type":"saml"`, 1), token).expect(t, 400, "KUMI-0001")
	s.call("POST", "/v1/identity-providers", `{"name":"okta","type":"oidc","client_id":"c","client_secret":"s"}`, token).expect(t, 400, "KUMI-0001")
	created := s.call("POST", "/v1/identity-providers", body, token).expect(t, 201, "")
	if _, ok := created.body["client_secret"]; ok {
		t.Fatal("secret answered")
	}
	if created.body["type"] != "oidc" || created.body["token_url"] != issuer.URL+"/token" || created.body["userinfo_url"] != issuer.URL+"/userinfo" ||
		created.body["authorization_url"] != issuer.URL+"/authorize" || created.body["redirect_uri"] != providerRedirectURI {
		t.Fatalf("created = %v", created.body)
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

func TestOIDCProviderIsRefusedWhenItsIssuerDoesNotAnswerOrIsAnother(t *testing.T) {
	s := newServer(t)
	token := s.signMFA(identitytest.TenantID, adminSubject, allScopes...)
	silent := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(silent.Close)
	other := startOIDCIssuer(t, "https://someone-else.test")

	for name, issuer := range map[string]string{"no answer": silent.URL, "another issuer": other.URL} {
		refused := s.call("POST", "/v1/identity-providers", `{"name":"corp","type":"oidc","issuer":"`+issuer+`","client_id":"c","client_secret":"s"}`, token).expect(t, 400, "KAGI-0026")
		problems, _ := refused.body["errors"].([]any)
		if len(problems) != 1 || problems[0].(map[string]any)["field"] != "issuer" {
			t.Fatalf("%s: problem = %v", name, refused.body)
		}
	}
	if got := s.call("GET", "/v1/identity-providers", "", token).expect(t, 200, "").body["data"].([]any); len(got) != 0 {
		t.Fatalf("a refused provider was kept: %v", got)
	}
}

func TestGoogleAndMicrosoftProvidersTakeOnlyTheirFields(t *testing.T) {
	s := newServer(t)
	token := s.signMFA(identitytest.TenantID, adminSubject, allScopes...)

	s.call("POST", "/v1/identity-providers", `{"name":"google","type":"google","issuer":"https://accounts.google.com","client_id":"g","client_secret":"s"}`, token).expect(t, 400, "KUMI-0001")
	google := s.call("POST", "/v1/identity-providers", `{"name":"google","type":"google","client_id":"g","client_secret":"s"}`, token).expect(t, 201, "")
	if google.body["type"] != "google" || google.body["redirect_uri"] != providerRedirectURI || google.body["token_url"] != nil {
		t.Fatalf("google = %v", google.body)
	}
	directory := "8c6a1f2e-9d3b-4c5a-a1e2-3f4b5c6d7e8f"
	s.call("POST", "/v1/identity-providers", `{"name":"entra","type":"microsoft","client_id":"m","directory_id":"`+directory+`"}`, token).expect(t, 400, "KUMI-0001")
	s.call("POST", "/v1/identity-providers", `{"name":"entra","type":"microsoft","client_id":"m","client_secret":"s","directory_id":"contoso.onmicrosoft.com"}`, token).expect(t, 400, "KUMI-0001")
	s.call("POST", "/v1/identity-providers", `{"name":"entra","type":"microsoft","client_id":"m","client_secret":"s"}`, token).expect(t, 400, "KUMI-0001")
	entra := s.call("POST", "/v1/identity-providers", `{"name":"entra","type":"microsoft","client_id":"m","client_secret":"s","directory_id":"`+directory+`"}`, token).expect(t, 201, "")
	if entra.body["type"] != "microsoft" || entra.body["directory_id"] != directory {
		t.Fatalf("entra = %v", entra.body)
	}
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

// TestNoRouteCreatesAnAppInAnotherTenant keeps out the route that gave an operator the secret of an app with the whole
// tenant-admin profile inside a customer (ADR 29).
func TestNoRouteCreatesAnAppInAnotherTenant(t *testing.T) {
	s := newServer(t)
	path := "/v1/tenants/" + identitytest.TenantID.String() + "/admin-apps"
	apps := len(s.env.Directory.Apps)
	for name, token := range map[string]string{
		"an operator":            s.signMFA(identitytest.PlatformID, operatorSubject, "kagi:tenants:apply", "kagi:tenants:invite", "kagi:apps:write"),
		"an app of the platform": s.signApp(identitytest.PlatformID, "ops", "kagi:tenants:apply", "kagi:apps:write"),
		"the Kanri's app":        s.signKanri("kagi:tenants:apply"),
	} {
		t.Run(name, func(t *testing.T) {
			s.call("POST", path, `{"name":"Acme admin"}`, token).expect(t, 404, "KUMI-0005")
		})
	}
	if len(s.env.Directory.Apps) != apps {
		t.Fatalf("apps = %+v", s.env.Directory.Apps)
	}
	spec, err := httpapi.ExportSpec(loadCatalog(t))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(spec), "admin-apps") || strings.Contains(string(spec), "createTenantAdminApp") {
		t.Fatal("the contract still has the route")
	}
}

// TestInvitationsAPINeverAnswersTheLink reads the raw answers of every invitation route while the link works.
func TestInvitationsAPINeverAnswersTheLink(t *testing.T) {
	s := newServer(t)
	operator := s.signMFA(identitytest.PlatformID, operatorSubject, "kagi:tenants:invite")
	path := "/v1/tenants/" + identitytest.TenantID.String() + "/invitations"
	body := `{"username":"bia","display_name":"Bia","email":"bia@acme.test"}`
	s.call("POST", path, body, operator).expect(t, 409, "KAGI-0048")
	s.env.Mailer.Sends = true
	sent := s.call("POST", path, body, operator).expect(t, 201, "")
	id, _ := sent.body["id"].(string)
	answers := []response{
		sent,
		s.call("POST", path+"/"+id+"/resend", "", operator).expect(t, 200, ""),
		s.call("GET", path, "", operator).expect(t, 200, ""),
		s.call("POST", path+"/"+id+"/cancel", "", operator).expect(t, 200, ""),
	}
	if len(s.env.Mailer.Sent) != 2 {
		t.Fatalf("sent = %+v", s.env.Mailer.Sent)
	}
	for _, message := range s.env.Mailer.Sent {
		_, token, _ := strings.Cut(message.Text, "#token=")
		token = strings.Fields(token)[0]
		for _, answer := range answers {
			raw, err := json.Marshal(answer.body)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), token) || strings.Contains(string(raw), "token") || strings.Contains(string(raw), "password") {
				t.Errorf("answer = %s", raw)
			}
		}
	}
	if sent.body["status"] != "pending" || sent.body["email"] != "bia@acme.test" || answers[3].body["status"] != "cancelled" {
		t.Fatalf("sent = %v, cancelled = %v", sent.body, answers[3].body)
	}
	s.call("POST", path+"/"+id+"/resend", "", operator).expect(t, 409, "KAGI-0013")
	s.call("GET", path, "", s.sign(identitytest.PlatformID, operatorSubject, "kagi:tenants:invite")).expect(t, 401, "KUMI-0002")
	s.call("GET", path, "", s.signMFA(identitytest.TenantID, adminSubject, "kagi:tenants:invite")).expect(t, 403, "KUMI-0004")
}

// TestTheInvitedAdminCreatesTheAppsOfItsTenant is the path to a customer's credential: the platform invites the person
// and the person, not the platform, gets the secret (ADR 42 section 5).
func TestTheInvitedAdminCreatesTheAppsOfItsTenant(t *testing.T) {
	s := newServer(t)
	s.env.Mailer.Sends = true
	operator := s.signMFA(identitytest.PlatformID, operatorSubject, "kagi:tenants:invite")
	invited := s.call("POST", "/v1/tenants/"+identitytest.TenantID.String()+"/invitations", `{"username":"bia","email":"bia@acme.test"}`, operator).expect(t, 201, "")
	_, token, _ := strings.Cut(s.env.Mailer.Sent[0].Text, "#token=")
	err := command.NewAcceptInvitation(s.env.Deps).Execute(context.Background(), command.AcceptInvitationInput{
		Token: strings.Fields(token)[0], NewPassword: "a long passphrase of bia",
	})
	if err != nil {
		t.Fatal(err)
	}
	person := s.signMFA(identitytest.TenantID, invited.body["id"].(string), "kagi:profiles:read", "kagi:apps:write")

	profile := s.call("GET", "/v1/profiles/tenant-admin", "", person).expect(t, 200, "")
	createApp := func(scopes []string) response {
		body, err := json.Marshal(map[string]any{"name": "Acme admin", "scopes": scopes})
		if err != nil {
			t.Fatal(err)
		}
		return s.call("POST", "/v1/apps", string(body), person)
	}
	createApp(toStrings(profile.body["scopes"])).expect(t, 403, "KAGI-0050")
	scopes := s.env.Deps.Catalog.KeepHeldBy(toStrings(profile.body["scopes"]), domain.BuildAppHolder(false))
	created := createApp(scopes).expect(t, 201, "")
	if created.body["client_secret"] == "" || created.header.Get("Cache-Control") != "no-store" ||
		!slices.Equal(toStrings(created.body["scopes"]), scopes) {
		t.Fatalf("created = %v", created.body)
	}
	gateway := createApp([]string{"mamori:decisions:write"}).expect(t, 201, "")
	if !slices.Equal(toStrings(gateway.body["audiences"]), []string{"mamori"}) {
		t.Fatalf("gateway = %v", gateway.body)
	}
	s.call("POST", "/v1/apps/"+gateway.body["app_id"].(string)+"/secret/rotate", "", person).expect(t, 200, "")
}

func TestConnectionsAPI(t *testing.T) {
	s := newServer(t)
	const path = "/v1/connections/kura"
	person := s.signMFA(identitytest.TenantID, adminSubject, "kagi:connections:read", "kagi:connections:write")

	for name, token := range map[string]string{
		"an app":              s.signApp(identitytest.TenantID, "erp", "kagi:connections:write"),
		"the Kura itself":     s.signClient(identitytest.TenantID, "kura-connection", "service:kura", "kagi:connections:write"),
		"a person without it": s.signMFA(identitytest.TenantID, adminSubject, "kagi:connections:read"),
	} {
		for _, method := range []string{"PUT", "DELETE"} {
			if got := s.call(method, path, "", token); got.status != 403 {
				t.Errorf("%s: %s = %d %v", name, method, got.status, got.body)
			}
		}
	}
	s.call("PUT", path, "", s.sign(identitytest.TenantID, adminSubject, "kagi:connections:write")).expect(t, 401, "KUMI-0002")
	list := func() map[string]any {
		t.Helper()
		data := s.call("GET", "/v1/connections", "", person).expect(t, 200, "").body["data"].([]any)
		if len(data) != 1 {
			t.Fatalf("connections = %v", data)
		}
		return data[0].(map[string]any)
	}
	if offered := list(); offered["service"] != "kura" || offered["status"] != "available" || offered["client_id"] != nil || offered["created_at"] != nil {
		t.Fatalf("offered = %v", offered)
	}
	created := s.call("PUT", path, "", person).expect(t, 200, "").body
	if created["status"] != "active" || created["client_id"] != identitytest.TenantID.String()+".kura-connection" || created["client_secret"] != nil ||
		!slices.Equal(toStrings(created["scopes"]), []string{"mamori:decisions:write"}) || !slices.Equal(toStrings(created["audiences"]), []string{"mamori"}) {
		t.Fatalf("created = %v", created)
	}
	if active := list(); active["status"] != "active" || active["created_at"] == nil {
		t.Fatalf("active = %v", active)
	}
	if apps := s.call("GET", "/v1/apps", "", s.sign(identitytest.TenantID, adminSubject, "kagi:apps:read")).expect(t, 200, "").body["data"].([]any); len(apps) != 0 {
		t.Fatalf("the apps have the connection: %v", apps)
	}
	s.call("PUT", "/v1/connections/kanri", "", person).expect(t, 404, "")
	s.call("DELETE", path, "", person).expect(t, 204, "")
	if gone := list(); gone["status"] != "available" {
		t.Fatalf("gone = %v", gone)
	}
}

func TestApplyTenantStateAPI(t *testing.T) {
	s := newServer(t)
	tenantID := ids.NewV7()
	tenant := tenantID.String()
	path := "/v1/tenants/" + tenant
	kanri := s.signKanri("kagi:tenants:apply")

	for name, token := range map[string]string{
		"a customer":                         s.sign(identitytest.TenantID, "x", "kagi:tenants:apply"),
		"a customer's app of the same name":  s.signApp(identitytest.TenantID, domain.ServiceKanri, "kagi:tenants:apply"),
		"the Kanri's app without the scope":  s.signKanri("kagi:users:write"),
		"an app of the platform":             s.signApp(identitytest.PlatformID, "ops", "kagi:tenants:apply"),
		"an operator with the second factor": s.signMFA(identitytest.PlatformID, operatorSubject, "kagi:tenants:apply"),
	} {
		t.Run(name, func(t *testing.T) {
			s.call("PUT", path, `{"status":"active","products":[],"version":1}`, token).expect(t, 403, "KUMI-0004")
		})
	}
	if _, ok := s.env.Store.Tenants[tenantID]; ok {
		t.Fatal("a refused caller created the tenant")
	}
	s.call("PUT", path, `{"status":"deleted","products":[],"version":1}`, kanri).expect(t, 400, "KUMI-0001")
	s.call("PUT", path, `{"status":"active","products":[],"version":0}`, kanri).expect(t, 400, "KUMI-0001")
	s.call("PUT", "/v1/tenants/"+identitytest.PlatformID.String(), `{"status":"suspended","products":[],"version":1}`, kanri).expect(t, 409, "KUMI-0006")

	applied := s.call("PUT", path, `{"status":"active","products":["nagare","kura"],"version":2}`, kanri).expect(t, 200, "")
	if applied.body["tenant_id"] != tenant || applied.body["status"] != "active" || applied.body["version"] != float64(2) ||
		!slices.Equal(toStrings(applied.body["products"]), []string{"kura", "nagare"}) {
		t.Fatalf("applied = %v", applied.body)
	}
	same := s.call("PUT", path, `{"status":"suspended","products":[],"version":2}`, kanri).expect(t, 200, "")
	if same.body["status"] != "active" {
		t.Fatalf("the applied version changes nothing: %v", same.body)
	}
	stale := s.call("PUT", path, `{"status":"suspended","products":[],"version":1}`, kanri).expect(t, 409, "KAGI-0009")
	if stale.body["applied_version"] != float64(2) || stale.header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("stale = %v %v", stale.header, stale.body)
	}
	last := s.env.Store.Audit[len(s.env.Store.Audit)-1]
	if last.TenantID.String() != tenant || last.Actor.Subject != identitytest.KanriClientID || last.Actor.Channel != domain.ChannelAPI {
		t.Fatalf("the caller audits on the target tenant: %+v", last)
	}
}

// TestEveryPlatformWriteInATenantIsAnOperatorAct walks the writes under /v1/tenants/{tenant_id}: each leaves an entry in
// the tenant's trail that says an operator acted, which Kiroku keeps with the trail off (ADR 41 section 6).
func TestEveryPlatformWriteInATenantIsAnOperatorAct(t *testing.T) {
	bodies := map[string]string{
		"PUT /v1/tenants/{tenant_id}":                                      `{"status":"active","products":["kiroku"],"version":1}`,
		"POST /v1/tenants/{tenant_id}/invitations":                         `{"username":"bia","email":"bia@acme.test"}`,
		"POST /v1/tenants/{tenant_id}/invitations/{invitation_id}/confirm": "",
		"POST /v1/tenants/{tenant_id}/invitations/{invitation_id}/resend":  "",
		"POST /v1/tenants/{tenant_id}/invitations/{invitation_id}/cancel":  "",
		"POST /v1/tenants/{tenant_id}/identity-domains/{domain}/release":   "",
		"POST /v1/tenants/{tenant_id}/recovery":                            "",
	}
	spec, err := httpapi.ExportSpec(loadCatalog(t))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err = yaml.Unmarshal(spec, &doc); err != nil {
		t.Fatal(err)
	}
	fill := strings.NewReplacer("{tenant_id}", identitytest.TenantID.String(), "{invitation_id}", ids.NewV7().String(), "{domain}", "acme.com")
	for path, item := range doc.Paths {
		for method := range item {
			if !strings.HasPrefix(path, "/v1/tenants/{tenant_id}") || method == "get" {
				continue
			}
			name := strings.ToUpper(method) + " " + path
			t.Run(name, func(t *testing.T) {
				body, ok := bodies[name]
				if !ok {
					t.Fatal("no body for the route")
				}
				s := newServer(t)
				s.env.Store.Audit = nil
				caller, token := operatorSubject, s.signMFA(identitytest.PlatformID, operatorSubject, "kagi:tenants:invite", "kagi:tenants:recover", "kagi:domains:release")
				if name == "PUT /v1/tenants/{tenant_id}" {
					caller, token = identitytest.KanriClientID, s.signKanri("kagi:tenants:apply")
				}
				answer := s.call(strings.ToUpper(method), fill.Replace(path), body, token)
				found := 0
				for _, entry := range s.env.Store.Audit {
					if entry.TenantID != identitytest.TenantID {
						continue
					}
					found++
					if !entry.ByOperator || entry.Actor.Subject != caller {
						t.Errorf("entry = %+v", entry)
					}
				}
				if found == 0 {
					t.Errorf("no entry in the tenant's trail: %d %v", answer.status, answer.body)
				}
			})
		}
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
	profiles := list.body["data"].([]any)
	names := make([]string, 0, len(profiles))
	for _, p := range profiles {
		names = append(names, p.(map[string]any)["name"].(string))
	}
	if !slices.Contains(names, "tenant-admin") || !slices.Contains(names, "viewer") || slices.Contains(names, "platform-operator") {
		t.Fatalf("profiles = %v", names)
	}

	s.call("POST", "/v1/profiles", `{"name":"ops","scopes":["kura:ledgers:read"]}`, s.sign(identitytest.TenantID, adminSubject, "kagi:profiles:write")).expect(t, 401, "KUMI-0002")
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
	s.call("PUT", "/v1/mfa-policy", `{"mfa":"optional"}`, s.sign(identitytest.TenantID, adminSubject, "kagi:policies:write")).expect(t, 401, "KUMI-0002")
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

func TestIdentityDomainsAPI(t *testing.T) {
	s := newServer(t)
	read := s.sign(identitytest.TenantID, adminSubject, "kagi:idps:read")
	write := s.signMFA(identitytest.TenantID, adminSubject, "kagi:idps:write")

	s.call("POST", "/v1/identity-domains", `{"domain":"acme.com"}`, read).expect(t, 403, "KUMI-0004")
	s.call("POST", "/v1/identity-domains", `{"domain":"acme.com"}`, s.sign(identitytest.TenantID, adminSubject, "kagi:idps:write")).expect(t, 401, "KUMI-0002")
	s.call("POST", "/v1/identity-domains", `{"domain":"gmail.com"}`, write).expect(t, 400, "KAGI-0041")
	s.call("POST", "/v1/identity-domains", `{"domain":"not a domain"}`, write).expect(t, 400, "KUMI-0001")
	claimed := s.call("POST", "/v1/identity-domains", `{"domain":"Acme.com"}`, write).expect(t, 201, "")
	value, _ := claimed.body["txt_value"].(string)
	if claimed.body["domain"] != "acme.com" || claimed.body["status"] != "pending" || claimed.body["txt_name"] != "_kumi-challenge.acme.com" ||
		!strings.HasPrefix(value, "kumi-verify=") || claimed.body["verified_at"] != nil {
		t.Fatalf("claimed = %v", claimed.body)
	}
	s.call("POST", "/v1/identity-domains", `{"domain":"acme.com"}`, write).expect(t, 409, "KUMI-0006")

	s.call("POST", "/v1/identity-domains/acme.com/verify", "", write).expect(t, 409, "KAGI-0042")
	s.env.DNS.SetTXT("_kumi-challenge.acme.com", value)
	verified := s.call("POST", "/v1/identity-domains/acme.com/verify", "", write).expect(t, 200, "")
	if verified.body["status"] != "verified" || verified.body["verified_at"] == nil {
		t.Fatalf("verified = %v", verified.body)
	}
	s.call("POST", "/v1/identity-domains/other.com/verify", "", write).expect(t, 404, "KUMI-0005")

	list := s.call("GET", "/v1/identity-domains", "", read).expect(t, 200, "")
	if data := list.body["data"].([]any); len(data) != 1 || data[0].(map[string]any)["status"] != "verified" {
		t.Fatalf("list = %v", list.body)
	}

	release := "/v1/tenants/" + identitytest.TenantID.String() + "/identity-domains/acme.com/release"
	s.call("POST", release, "", s.signMFA(identitytest.TenantID, adminSubject, "kagi:domains:release")).expect(t, 403, "KUMI-0004")
	s.call("POST", release, "", s.signMFA(identitytest.PlatformID, operatorSubject, "kagi:domains:release")).expect(t, 204, "")
	s.call("DELETE", "/v1/identity-domains/acme.com", "", write).expect(t, 404, "KUMI-0005")
	s.call("POST", "/v1/identity-domains", `{"domain":"acme.com"}`, write).expect(t, 201, "")
	s.call("DELETE", "/v1/identity-domains/acme.com", "", write).expect(t, 204, "")
}
