package httpapi_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/httpapi"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const (
	assertionIP    = "198.51.100.7"
	forwardedIP    = "203.0.113.250"
	goodAssertion  = "console-assertion"
	signInEmail    = "ana@acme.test"
	signInPassword = "correct horse battery"
	signInBody     = `{"email":"ana@acme.test","password":"correct horse battery","code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM","nonce":"n-1","dpop_jkt":"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}`
)

// consoleVerifier takes one assertion, which says the browser is at assertionIP.
type consoleVerifier struct{}

func (consoleVerifier) VerifyConsoleAssertion(_ context.Context, assertion string) (domain.SignInClient, error) {
	if assertion != goodAssertion {
		return domain.SignInClient{}, errs.New(errs.Unauthenticated, "the console's client assertion is invalid")
	}
	return domain.SignInClient{IP: assertionIP, UserAgent: "Firefox"}, nil
}

type signInServer struct {
	t      *testing.T
	env    identitytest.Env
	router http.Handler
}

func newSignInServer(t *testing.T, verifier domain.ConsoleClientVerifier, perSecond float64) *signInServer {
	t.Helper()
	env := identitytest.NewEnv()
	d := env.Deps
	provisioned := identitytest.Start
	env.Store.Tenants[identitytest.TenantID] = domain.Tenant{ID: identitytest.TenantID, Status: domain.StatusActive, ProvisionedAt: &provisioned}
	anaID := ids.UUID{0x01, 0x99, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0xa0, 0x01}
	env.SignIn.AddPerson(identitytest.SignInPerson{
		Account: domain.SignInAccount{TenantID: identitytest.TenantID, UserID: anaID}, Email: signInEmail, Password: signInPassword, MustChange: true,
	})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keySet := auth.NewStaticKeySet(jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: string(jose.ES256), Use: "sig"})
	verifierOfTokens, err := auth.NewVerifier(keySet, issuer, audience, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		Installation: auth.InstallationSaaS,
		Verifier:     verifierOfTokens, Resolver: knownTenants{}, Logger: slog.New(slog.DiscardHandler), DocsMode: httpapi.DocsProtected,
		ConsoleClients: verifier, SignInRate: perSecond,
		UseCases: httpapi.UseCases{
			DiscoverSignIn: command.NewDiscoverSignIn(d), SignInWithPassword: command.NewSignInWithPassword(d),
			ChangeSignInPassword: command.NewChangeSignInPassword(d), StartMfaSetup: command.NewStartMfaSetup(d),
			ConfirmMfaSetup: command.NewConfirmMfaSetup(d), VerifySignInMfa: command.NewVerifySignInMfa(d),
			RequestPasswordReset: command.NewRequestPasswordReset(d), ConfirmPasswordReset: command.NewConfirmPasswordReset(d),
			AcceptInvitation: command.NewAcceptInvitation(d),
			Catalog:          d.Catalog, IsPlatform: d.Settings.IsPlatform,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &signInServer{t: t, env: env, router: recorder.Wrap(router)}
}

func (s *signInServer) call(path, body, assertion string) response {
	s.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/sign-in/"+path, strings.NewReader(body))
	req.RemoteAddr = "10.1.2.3:5555"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", forwardedIP)
	if assertion != "" {
		req.Header.Set(httpapi.ClientHeader, assertion)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	res := response{status: rec.Code, header: rec.Header()}
	if rec.Body.Len() > 0 {
		res.body = map[string]any{}
		if err := json.Unmarshal(rec.Body.Bytes(), &res.body); err != nil {
			s.t.Fatalf("%s: %s", path, rec.Body.String())
		}
	}
	return res
}

func TestSignInRoutesDoNotExistWithoutTheConsole(t *testing.T) {
	s := newSignInServer(t, nil, 0)
	s.call("discover", `{"email":"ana@acme.test"}`, goodAssertion).expect(t, 404, "KUMI-0005")
}

func TestSignInRoutesNeedTheConsoleAssertion(t *testing.T) {
	s := newSignInServer(t, consoleVerifier{}, 0)
	s.call("discover", `{"email":"ana@acme.test"}`, "").expect(t, 401, "")
	s.call("password", signInBody, "a forged assertion").expect(t, 401, "")
	if len(s.env.SignIns.Attempts) != 0 {
		t.Fatal("a refused assertion reached the sign-in")
	}
}

func TestSignInRoutesHaveACeilingOfCalls(t *testing.T) {
	s := newSignInServer(t, consoleVerifier{}, 1)
	s.call("discover", `{"email":"ana@acme.test"}`, goodAssertion).expect(t, 200, "")
	s.call("discover", `{"email":"ana@acme.test"}`, goodAssertion).expect(t, 429, "")
}

func TestSignInDiscoverAndPasswordAnswerTheSameForAnUnknownEmail(t *testing.T) {
	s := newSignInServer(t, consoleVerifier{}, 0)

	known := s.call("discover", `{"email":"ana@acme.test"}`, goodAssertion).expect(t, 200, "")
	unknown := s.call("discover", `{"email":"ghost@acme.test"}`, goodAssertion).expect(t, 200, "")
	if !reflect.DeepEqual(known.body, unknown.body) || known.body["password"] != true || known.body["passkey"] != false {
		t.Fatalf("known = %v, unknown = %v", known.body, unknown.body)
	}

	wrong := s.call("password", strings.Replace(signInBody, signInPassword, "not the password", 1), goodAssertion).expect(t, 401, "KAGI-0014")
	ghost := s.call("password", strings.Replace(signInBody, signInEmail, "ghost@acme.test", 1), goodAssertion).expect(t, 401, "KAGI-0014")
	delete(wrong.body, "instance")
	delete(ghost.body, "instance")
	delete(wrong.body, "trace_id")
	delete(ghost.body, "trace_id")
	if !reflect.DeepEqual(wrong.body, ghost.body) {
		t.Fatalf("wrong password %v, unknown email %v", wrong.body, ghost.body)
	}
}

func TestSignInAPIRunsTheFirstSignInWithTheAssertionIP(t *testing.T) {
	s := newSignInServer(t, consoleVerifier{}, 0)

	step := s.call("password", signInBody, goodAssertion).expect(t, 200, "")
	if step.body["next"] != "password_change" || step.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("step = %v, headers = %v", step.body, step.header)
	}
	token := step.body["flow_token"].(string)
	s.call("mfa/setup", `{"flow_token":"`+token+`","type":"app"}`, goodAssertion).expect(t, 401, "KAGI-0018")
	s.call("password-change", `{"flow_token":"`+token+`","new_password":"short"}`, goodAssertion).expect(t, 400, "KAGI-0004")
	step = s.call("password-change", `{"flow_token":"`+token+`","new_password":"a brand new passphrase"}`, goodAssertion).expect(t, 200, "")
	if step.body["next"] != "mfa_setup" {
		t.Fatalf("step = %v", step.body)
	}
	setup := s.call("mfa/setup", `{"flow_token":"`+token+`","type":"app"}`, goodAssertion).expect(t, 200, "")
	if setup.body["secret"] == "" || setup.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("setup = %v", setup.body)
	}
	s.call("mfa/confirm", `{"flow_token":"`+token+`","passcode":"000000"}`, goodAssertion).expect(t, 401, "KAGI-0017")
	result := s.call("mfa/confirm", `{"flow_token":"`+token+`","passcode":"`+identitytest.Passcode+`"}`, goodAssertion).expect(t, 200, "")
	codes, _ := result.body["recovery_codes"].([]any)
	if result.body["code"] == "" || result.body["client_id"] != identitytest.TenantID.String()+".console" || len(codes) != 1 {
		t.Fatalf("result = %v", result.body)
	}
	s.call("mfa/verify", `{"flow_token":"`+token+`","passcode":"`+identitytest.Passcode+`"}`, goodAssertion).expect(t, 401, "KAGI-0018")

	if s.env.SignIn.Codes[0].ClientIP != assertionIP {
		t.Fatalf("the code carries %q", s.env.SignIn.Codes[0].ClientIP)
	}
	for _, entry := range s.env.Store.Audit {
		if entry.Actor.IP != assertionIP || entry.Actor.ClientID != domain.ConsoleClientID {
			t.Fatalf("audit %s took the IP %q, not the assertion's", entry.Action, entry.Actor.IP)
		}
	}
	if len(s.env.Store.Audit) == 0 {
		t.Fatal("nothing audited")
	}
}

func TestPasswordResetAPIAcceptsEveryEmailAndSetsThePasswordOnce(t *testing.T) {
	s := newSignInServer(t, consoleVerifier{}, 0)
	s.env.Mailer.Sends = true
	if err := s.env.Directory.SavePasswordRecovery(context.Background(), identitytest.TenantID, domain.PasswordRecovery{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if s.call("discover", `{"email":"ghost@acme.test"}`, goodAssertion).expect(t, 200, "").body["password_reset"] != true {
		t.Fatal("discover does not offer the reset")
	}

	s.call("password-reset", `{"email":"ana@acme.test"}`, "").expect(t, 401, "")
	known := s.call("password-reset", `{"email":"ana@acme.test"}`, goodAssertion).expect(t, 202, "")
	unknown := s.call("password-reset", `{"email":"ghost@acme.test"}`, goodAssertion).expect(t, 202, "")
	if known.body != nil || unknown.body != nil || len(s.env.Mailer.Sent) != 1 {
		t.Fatalf("known = %v, unknown = %v, sent = %d", known.body, unknown.body, len(s.env.Mailer.Sent))
	}
	_, token, _ := strings.Cut(s.env.Mailer.Sent[0].Text, "#token=")
	token = strings.Fields(token)[0]

	s.call("password-reset/confirm", `{"reset_token":"`+token+`","new_password":"short"}`, goodAssertion).expect(t, 400, "KAGI-0004")
	s.call("password-reset/confirm", `{"reset_token":"`+token+`","new_password":"a brand new passphrase"}`, goodAssertion).expect(t, 204, "")
	s.call("password-reset/confirm", `{"reset_token":"`+token+`","new_password":"another passphrase"}`, goodAssertion).expect(t, 401, "KAGI-0031")
	for _, entry := range s.env.Store.Audit {
		if entry.Actor.IP != assertionIP {
			t.Fatalf("audit %s took the IP %q, not the assertion's", entry.Action, entry.Actor.IP)
		}
	}
}

func TestAcceptInvitationAPIUsesTheLinkUp(t *testing.T) {
	s := newSignInServer(t, consoleVerifier{}, 0)
	s.env.Mailer.Sends = true
	operator := domain.Actor{Subject: "op", ClientID: "platform.console", TenantID: identitytest.PlatformID, Caller: auth.CallerOperator, Channel: domain.ChannelAPI, MFA: true}
	_, err := command.NewInviteFirstAdmin(s.env.Deps).Execute(identitytest.WithTenant(context.Background(), identitytest.PlatformID),
		command.InviteFirstAdminInput{Actor: operator, TenantID: identitytest.TenantID, Username: "bia", Email: "bia@acme.test"})
	if err != nil {
		t.Fatal(err)
	}
	_, token, _ := strings.Cut(s.env.Mailer.Sent[0].Text, "#token=")
	body := func(token, password string) string {
		return `{"invitation_token":"` + strings.Fields(token)[0] + `","new_password":"` + password + `"}`
	}
	const password = "a brand new passphrase"
	s.call("invitation/accept", body(token, password), "").expect(t, 401, "")
	s.call("invitation/accept", body("never-issued", password), goodAssertion).expect(t, 401, "KAGI-0049")
	s.call("invitation/accept", body(token, "short"), goodAssertion).expect(t, 400, "KAGI-0004")
	s.call("invitation/accept", body(token, password), goodAssertion).expect(t, 204, "")
	s.call("invitation/accept", body(token, password), goodAssertion).expect(t, 401, "KAGI-0049")
	last := s.env.Store.Audit[len(s.env.Store.Audit)-1]
	if last.Action != domain.ActionInvitationAccepted || last.Actor.IP != assertionIP {
		t.Fatalf("audit = %+v", last)
	}
}

func TestSignInAPITakesTheStepUpOfTheConsole(t *testing.T) {
	for body, want := range map[string]string{
		signInBody: "done",
		strings.Replace(signInBody, `{"email"`, `{"step_up":true,"email"`, 1):  "mfa_setup",
		strings.Replace(signInBody, `{"email"`, `{"step_up":false,"email"`, 1): "done",
	} {
		s := newSignInServer(t, consoleVerifier{}, 0)
		s.env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional
		s.env.SignIn.People[0].MustChange = false
		if step := s.call("password", body, goodAssertion).expect(t, 200, ""); step.body["next"] != want {
			t.Errorf("%s: step = %v, want %s", body, step.body, want)
		}
	}
}
