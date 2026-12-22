//go:build integration

package e2e

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type appCredentials struct {
	ID           string `json:"app_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// seedAdminApp answers credentials of the app a tenant is provisioned with, which holds the whole tenant-admin profile.
// Kagi generates its secret and tells nobody, so the test writes one of its own in the engine's database. The path of a
// real customer is onboardFirstAdmin.
func seedAdminApp(t *testing.T, f startedFork, tenant ids.UUID) appCredentials {
	t.Helper()
	app := appCredentials{ClientID: tenant.String() + "." + domain.AdminAppID, ClientSecret: ids.NewV7().String()}
	execEngineSQL(t, f, "update application set client_secret = $1 where client_id = $2", app.ClientSecret, app.ClientID)
	return app
}

// onboardFirstAdmin gives the tenant its first admin as ADR 29 does: the operator proves the second factor and onboards
// the person, who changes the temporary password, enrols a second factor and gets a token of its own.
// From then on the platform onboards nobody else.
func onboardFirstAdmin(t *testing.T, f startedFork, bff consoleBFF, tenant ids.UUID) personAPI {
	t.Helper()
	const email = "first.admin@acme.test"
	waitForLog(t, f, backfilledLine)
	operator := openKagiAPI(t, f, bff, signInWithTOTP(t, f, bff, bootstrapEmail, bootstrapPass))
	var onboarded struct {
		UserID            string `json:"user_id"`
		TemporaryPassword string `json:"temporary_password"`
	}
	callKagiAs(t, f, operator, http.MethodPost, "/v1/tenants/"+tenant.String()+"/onboarding/people",
		`{"username":"first-admin","email":"`+email+`","profile":"tenant-admin"}`, http.StatusCreated, &onboarded)
	actor := readPersonActor(t, f, operator)
	if caller := readKumiClaims(t, operator.token).Caller; caller != "operator" {
		t.Fatalf("a person of the platform calls as %q", caller)
	}
	checkAuditFactBy(t, f, tenant, domain.ActionOnboardingCreated, actor, true)
	checkAuditFactBy(t, f, f.platform, domain.ActionOnboardingCreated, actor, false)

	const password = "First Admin Passphrase 2026"
	step := bff.startSignIn(t, f, resetIP, email, onboarded.TemporaryPassword, newPKCE()).expect(t, http.StatusOK, "")
	if step.body["next"] != "password_change" {
		t.Fatalf("step = %s", step.raw)
	}
	bff.signIn(t, f, "password-change", resetIP, map[string]any{"flow_token": step.body["flow_token"], "new_password": password}).expect(t, http.StatusOK, "")
	person := openKagiAPI(t, f, bff, signInWithTOTP(t, f, bff, email, password))
	if got := readPersonActor(t, f, person); got != (cloudevent.Actor{ID: onboarded.UserID, Type: cloudevent.ActorUser}) {
		t.Fatalf("the first admin acts as %+v, want the person %s", got, onboarded.UserID)
	}

	people := "/v1/tenants/" + tenant.String() + "/onboarding/people"
	for path, body := range map[string]string{
		people: `{"username":"second-admin","email":"second.admin@acme.test","profile":"tenant-admin"}`,
		people + "/" + onboarded.UserID + "/reissue": "",
		people + "/" + onboarded.UserID + "/cancel":  "",
	} {
		var refused problemCode
		callKagiAs(t, f, operator, http.MethodPost, path, body, http.StatusConflict, &refused)
		if refused.Code != string(domain.ErrTenantEntered.Code) {
			t.Fatalf("%s after the first admin entered = %+v", path, refused)
		}
	}
	return person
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

// createAdminApp has the tenant's admin create an app with every scope of its own profile.
func createAdminApp(t *testing.T, f startedFork, person personAPI) appCredentials {
	t.Helper()
	var profile struct {
		Scopes []string `json:"scopes"`
	}
	callKagiAs(t, f, person, http.MethodGet, "/v1/profiles/"+domain.ProfileTenantAdmin, "", http.StatusOK, &profile)
	body, err := json.Marshal(map[string]any{"name": "tenant admin", "scopes": profile.Scopes})
	if err != nil {
		t.Fatal(err)
	}
	var app appCredentials
	callKagiAs(t, f, person, http.MethodPost, "/v1/apps", string(body), http.StatusCreated, &app)
	return app
}
