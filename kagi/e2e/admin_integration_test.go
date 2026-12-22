//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/catalog"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type appCredentials struct {
	ID           string `json:"app_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

const (
	seededAppID     = "0199aaaa-0000-7000-8000-0000000000e2"
	seededAppSecret = "seeded-app-secret-for-the-e2e"
)

// seedAdminApp writes an app of the test straight in the engine's database, as a copy of the tenant's console with every
// scope of the tenant-admin that takes an app. A second call finds the one of the first. The path of a real customer is
// enterFirstAdmin, who creates the apps.
func seedAdminApp(t *testing.T, f startedFork, tenant ids.UUID) appCredentials {
	t.Helper()
	loaded, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	profile, _ := loaded.FindProfile(domain.ProfileTenantAdmin)
	app := domain.BuildM2MApp(tenant, seededAppID, "Seeded", seededAppSecret, loaded.KeepHeldBy(profile.Scopes, domain.BuildAppHolder(tenant == f.platform)))
	scopes := make([]map[string]string, 0, len(app.Scopes))
	for _, scope := range app.Scopes {
		scopes = append(scopes, map[string]string{"name": scope, "displayName": scope, "description": scope})
	}
	columns := encodeJSON(t, map[string]string{
		"name": app.Name(), "display_name": app.DisplayName, "client_id": app.ClientID(), "client_secret": app.ClientSecret, "scopes": encodeJSON(t, scopes),
		"tags": `["kumi:m2m"]`, "grant_types": `["client_credentials"]`, "redirect_uris": "[]", "providers": "[]", "signin_methods": "[]",
		"token_attributes": "[]", "federated_credentials": "[]", "token_endpoint_auth_method": "",
	})
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(time.Second) {
		err = copyConsole(t.Context(), f.engineDB, tenant, app.ClientID(), columns)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the console of %s never came: %v", tenant, err)
		}
	}
	return appCredentials{ID: seededAppID, ClientID: app.ClientID(), ClientSecret: app.ClientSecret}
}

func copyConsole(ctx context.Context, engineDB string, tenant ids.UUID, clientID, columns string) error {
	conn, err := pgx.Connect(ctx, engineDB)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	if _, err = conn.Exec(ctx, `INSERT INTO application SELECT (jsonb_populate_record(a, $1::jsonb)).* FROM application a WHERE client_id = $2
		ON CONFLICT DO NOTHING`, columns, tenant.String()+".console"); err != nil {
		return err
	}
	var copied bool
	err = conn.QueryRow(ctx, "SELECT EXISTS (SELECT FROM application WHERE client_id = $1)", clientID).Scan(&copied)
	if err == nil && !copied {
		err = errors.New("the tenant is not provisioned yet")
	}
	return err
}

func encodeJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// waitForPlatformToken waits for the platform tenant and answers a token of an app of it.
func waitForPlatformToken(t *testing.T, f startedFork, scope string) string {
	t.Helper()
	app := seedAdminApp(t, f, f.platform)
	return waitForToken(t, f.idp, app.ClientID, app.ClientSecret, scope)
}

const (
	firstAdminEmail    = "first.admin@acme.test"
	firstAdminPassword = "First Admin Passphrase 2026"
	// inviteeIP keeps the links tried here out of the limit of resetIP.
	inviteeIP = "198.51.100.61"
)

type invitation struct {
	ID     string `json:"id"`
	Email  string `json:"email"`
	Status string `json:"status"`
}

// enterOperator enrols the second factor of the person of the configuration, once in each fork, and answers a token of
// theirs for Kagi.
func enterOperator(t *testing.T, f startedFork, bff consoleBFF) personAPI {
	t.Helper()
	checkFirstJWKS(t, f)
	waitForLog(t, f, backfilledLine)
	waitForLog(t, f, bootstrapAdminLine)
	return openKagiAPI(t, f, bff, signInWithTOTP(t, f, bff, bootstrapEmail, bootstrapPass))
}

// checkFirstJWKS reads the keys as soon as the server listens: a sign-in may come right then, so the signing key is
// already there.
func checkFirstJWKS(t *testing.T, f startedFork) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(200 * time.Millisecond) {
		resp, err := http.Get(f.idp + "/.well-known/access-token-jwks")
		if err != nil {
			if time.Now().After(deadline) {
				t.Fatalf("the fork never listened: %v", err)
			}
			continue
		}
		var set jose.JSONWebKeySet
		err = json.NewDecoder(resp.Body).Decode(&set)
		_ = resp.Body.Close()
		if err != nil || len(set.Keys) == 0 {
			t.Fatalf("the first JWKS has no key: %d %v", resp.StatusCode, err)
		}
		return
	}
}

// enteredAdmin is a tenant-admin in the console, with the second factor just proved.
type enteredAdmin struct {
	personAPI
	id      string
	session consoleSession
	secret  string
}

// inviteAdmin is the short path of enterFirstAdmin, for the tests about something else: the invitation, the password and
// the second factor. The password is userPassword.
func inviteAdmin(t *testing.T, f startedFork, bff consoleBFF, operator personAPI, tenant ids.UUID, email string) enteredAdmin {
	t.Helper()
	var invited invitation
	body := fmt.Sprintf(`{"username":"first-admin","email":%q}`, email)
	callKagiAs(t, f, operator, http.MethodPost, "/v1/tenants/"+tenant.String()+"/invitations", body, http.StatusCreated, &invited)
	token := readInvitationToken(t, readMail(t, f.mailpit, email))
	bff.signIn(t, f, "invitation/accept", inviteeIP, map[string]any{"invitation_token": token, "new_password": userPassword}).expect(t, http.StatusNoContent, "")
	admin := enteredAdmin{id: invited.ID}
	admin.session, admin.secret = enrolWithTOTP(t, f, bff, email, userPassword)
	admin.session.grant = bff.refreshFrom(t, f, admin.session, resetIP)
	if admin.session.grant.AccessToken == "" {
		t.Fatalf("no token for Kagi: %+v", admin.session.grant)
	}
	admin.personAPI = personAPI{token: admin.session.grant.AccessToken, key: admin.session.key}
	return admin
}

// enterFirstAdmin gives the tenant its first admin as ADR 42 section 5 does: the operator proves the second factor and
// invites the person, who opens the link of the email, chooses the password, enrols a second factor and gets a token of
// its own. From then on the platform invites nobody else. The fork needs resetEnv("env").
func enterFirstAdmin(t *testing.T, f startedFork, bff consoleBFF, operator personAPI, tenant ids.UUID) personAPI {
	t.Helper()
	actor := readPersonActor(t, f, operator)
	if caller := readKumiClaims(t, operator.token).Caller; caller != "operator" {
		t.Fatalf("a person of the platform calls as %q", caller)
	}
	path := "/v1/tenants/" + tenant.String() + "/invitations"
	var tokens []string
	call := func(method, path, body string, want int) invitation {
		t.Helper()
		var raw json.RawMessage
		callKagiAs(t, f, operator, method, path, body, want, &raw)
		for _, token := range tokens {
			if strings.Contains(string(raw), token) {
				t.Fatalf("%s %s answers the link", method, path)
			}
		}
		var answer invitation
		if err := json.Unmarshal(raw, &answer); err != nil {
			t.Fatal(err)
		}
		return answer
	}
	readLink := func() string {
		t.Helper()
		token := readInvitationToken(t, readMail(t, f.mailpit, firstAdminEmail))
		tokens = append(tokens, token)
		return token
	}
	accept := func(token, password string, want int, code string) {
		t.Helper()
		bff.signIn(t, f, "invitation/accept", inviteeIP, map[string]any{"invitation_token": token, "new_password": password}).expect(t, want, code)
	}
	const body = `{"username":"first-admin","display_name":"First Admin","email":"` + firstAdminEmail + `"}`

	former := call(http.MethodPost, path, body, http.StatusCreated)
	checkAuditFactBy(t, f, tenant, domain.ActionInvitationSent, actor, true)
	checkAuditFactBy(t, f, f.platform, domain.ActionInvitationSent, actor, false)
	formerToken := readLink()
	call(http.MethodPost, path+"/"+former.ID+"/resend", "", http.StatusOK)
	token := readLink()
	accept(formerToken, firstAdminPassword, http.StatusUnauthorized, "KAGI-0049")
	accept(token, "short", http.StatusBadRequest, "KAGI-0004")
	accept(token, firstAdminPassword, http.StatusNoContent, "")
	accept(token, firstAdminPassword, http.StatusUnauthorized, "KAGI-0049")

	invited := call(http.MethodPost, path, body, http.StatusCreated)
	bff.startSignIn(t, f, inviteeIP, firstAdminEmail, firstAdminPassword, newPKCE()).expect(t, http.StatusUnauthorized, "KAGI-0014")
	accept(readLink(), firstAdminPassword, http.StatusNoContent, "")
	person := openKagiAPI(t, f, bff, signInWithTOTP(t, f, bff, firstAdminEmail, firstAdminPassword))
	if got := readPersonActor(t, f, person); got != (cloudevent.Actor{ID: invited.ID, Type: cloudevent.ActorUser}) {
		t.Fatalf("the first admin acts as %+v, want the person %s", got, invited.ID)
	}

	for path, body := range map[string]string{
		path:                                `{"username":"second-admin","email":"second.admin@acme.test"}`,
		path + "/" + invited.ID + "/resend": "",
		path + "/" + invited.ID + "/cancel": "",
	} {
		var refused problemCode
		callKagiAs(t, f, operator, http.MethodPost, path, body, http.StatusConflict, &refused)
		if refused.Code != string(domain.ErrTenantEntered.Code) {
			t.Fatalf("%s after the first admin entered = %+v", path, refused)
		}
	}
	var list struct {
		Data      []invitation `json:"data"`
		EnteredAt string       `json:"entered_at"`
	}
	callKagiAs(t, f, operator, http.MethodGet, path, "", http.StatusOK, &list)
	if len(list.Data) != 2 || list.Data[0].ID != invited.ID || list.Data[0].Status != "accepted" || list.Data[0].Email != "" ||
		list.Data[1].Status != "cancelled" || list.EnteredAt == "" {
		t.Fatalf("invitations = %+v", list)
	}
	log := readLog(t, f)
	for _, token := range tokens {
		if strings.Contains(log, token) {
			t.Fatal("the log has the link of an invitation")
		}
	}
	return person
}

func readInvitationToken(t *testing.T, msg mailMessage) string {
	t.Helper()
	const link = consoleURL + "/accept-invitation#token="
	_, token, ok := strings.Cut(msg.Text, link)
	if !ok || !strings.Contains(msg.HTML, link) || msg.From.Address != resetFrom {
		t.Fatalf("no console link in the message: %+v", msg)
	}
	return strings.Fields(token)[0]
}

func openKagiAPI(t *testing.T, f startedFork, bff consoleBFF, session consoleSession) personAPI {
	t.Helper()
	grant := bff.refreshFrom(t, f, session, resetIP)
	if grant.AccessToken == "" {
		t.Fatalf("no token for Kagi: %+v", grant)
	}
	return personAPI{token: grant.AccessToken, key: session.key}
}

// readPersonActor is readEventActor for the token of a person, which is DPoP-bound and passes only with a proof.
func readPersonActor(t *testing.T, f startedFork, person personAPI) cloudevent.Actor {
	t.Helper()
	proofs, err := auth.NewProofVerifier(auth.ProofConfig{Origins: []string{f.api}})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, f.api+"/v1/users", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "DPoP "+person.token)
	req.Header.Set("DPoP", person.key.prove(t, req.Method, req.URL.String(), person.token))
	claims, _, err := newKagiVerifier(t, f).VerifyRequest(req, proofs)
	if err != nil {
		t.Fatal(err)
	}
	return buildEventActor(t, claims)
}

// createAdminApp has the tenant's admin create an app with every scope of its own profile that takes an app.
func createAdminApp(t *testing.T, f startedFork, person personAPI) appCredentials {
	t.Helper()
	var profile struct {
		Scopes []string `json:"scopes"`
	}
	callKagiAs(t, f, person, http.MethodGet, "/v1/profiles/"+domain.ProfileTenantAdmin, "", http.StatusOK, &profile)
	var scopeCatalog struct {
		Modules []struct {
			Scopes []struct {
				Name    string   `json:"name"`
				Callers []string `json:"callers"`
			} `json:"scopes"`
		} `json:"modules"`
	}
	callKagiAs(t, f, person, http.MethodGet, "/v1/scopes", "", http.StatusOK, &scopeCatalog)
	var scopes []string
	for _, module := range scopeCatalog.Modules {
		for _, scope := range module.Scopes {
			takesApps := len(scope.Callers) == 0 || slices.Contains(scope.Callers, "app")
			if takesApps && slices.Contains(profile.Scopes, scope.Name) {
				scopes = append(scopes, scope.Name)
			}
		}
	}
	body, err := json.Marshal(map[string]any{"name": "tenant admin", "scopes": scopes})
	if err != nil {
		t.Fatal(err)
	}
	var app appCredentials
	callKagiAs(t, f, person, http.MethodPost, "/v1/apps", string(body), http.StatusCreated, &app)
	return app
}
