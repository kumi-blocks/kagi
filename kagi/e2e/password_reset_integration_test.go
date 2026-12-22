//go:build integration

package e2e

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

const (
	consoleURL    = "https://console.kumi.test"
	resetFrom     = "no-reply@kumi.test"
	platformFrom  = "no-reply@customer.test"
	resetPassword = "Ana Reset Passphrase 2026"
	resetIP       = "198.51.100.60"
)

type mailMessage struct {
	From struct {
		Address string `json:"Address"`
	} `json:"From"`
	Subject string `json:"Subject"`
	Text    string `json:"Text"`
	HTML    string `json:"HTML"`
}

// readMail waits for the newest message to `to` in Mailpit and answers it whole, with its text and HTML parts.
func readMail(t *testing.T, m mailpit, to string) mailMessage {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var found struct {
			Messages []struct {
				ID string `json:"ID"`
			} `json:"messages"`
		}
		readJSON(t, buildMailSearch(m, to), &found)
		if len(found.Messages) > 0 {
			var msg mailMessage
			readJSON(t, m.api+"/api/v1/message/"+found.Messages[0].ID, &msg)
			return msg
		}
		if time.Now().After(deadline) {
			t.Fatalf("no message to %s in Mailpit", to)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func countMail(t *testing.T, m mailpit, to string) int {
	t.Helper()
	var found struct {
		Messages []struct {
			ID string `json:"ID"`
		} `json:"messages"`
	}
	readJSON(t, buildMailSearch(m, to), &found)
	return len(found.Messages)
}

func buildMailSearch(m mailpit, to string) string {
	return m.api + "/api/v1/search?query=" + url.QueryEscape("to:"+to)
}

// readResetToken takes the token out of the console link of the message's text part.
func readResetToken(t *testing.T, msg mailMessage) string {
	t.Helper()
	_, token, ok := strings.Cut(msg.Text, consoleURL+"/reset-password#token=")
	if !ok || !strings.Contains(msg.HTML, consoleURL+"/reset-password#token=") {
		t.Fatalf("no console link in the message: %+v", msg)
	}
	return strings.Fields(token)[0]
}

func resetEnv(source string) []string {
	return []string{"KAGI_PASSWORD_RESET_EMAIL=" + source, "KAGI_CONSOLE_URL=" + consoleURL}
}

// TestPasswordResetEndToEnd runs the console's "forgot password" of ADR 30 phase B against the fork, with Kumi's own
// SMTP server from the environment: the same 202 for every email, the link in the text and the HTML of the message,
// a password the policy refuses keeps the link, the reset uses it up, ends the refresh token and audits the browser IP.
func TestPasswordResetEndToEnd(t *testing.T) {
	ctx := context.Background()
	bff := startConsoleBFF(t)
	f := startForkWith(t, ctx, forkOptions{env: append(resetEnv("env"), "KAGI_CONSOLE_JWKS_URI="+bff.jwks)})

	tenant := ids.NewV7()
	provisionTenant(t, f, tenant)
	admin := seedAdminApp(t, f, tenant)
	adminToken := waitForToken(t, f.idp, admin.ClientID, admin.ClientSecret, "kagi:users:write kagi:policies:write kagi:audit:read")
	const email = "ana.reset@acme.test"
	createPerson(t, f, adminToken, "ana", email)

	discovered := bff.signIn(t, f, "discover", resetIP, map[string]any{"email": "ghost@acme.test"}).expect(t, http.StatusOK, "")
	if discovered.body["password_reset"] != true {
		t.Fatalf("discover = %s", discovered.raw)
	}

	t.Run("no link while the tenant's recovery is off", func(t *testing.T) {
		bff.signIn(t, f, "password-reset", resetIP, map[string]any{"email": email}).expect(t, http.StatusAccepted, "")
		time.Sleep(2 * time.Second)
		if n := countMail(t, f.mailpit, email); n != 0 {
			t.Fatalf("%d messages sent with the recovery off", n)
		}
	})
	callAPI(t, f.api, adminToken, http.MethodPut, "/v1/password-recovery", `{"enabled":true}`, http.StatusOK, nil)

	session := signInWithTOTP(t, f, bff, email, userPassword)
	var token string
	t.Run("the same answer for every email and one link", func(t *testing.T) {
		unknown := bff.signIn(t, f, "password-reset", resetIP, map[string]any{"email": "ghost@acme.test"}).expect(t, http.StatusAccepted, "")
		known := bff.signIn(t, f, "password-reset", resetIP, map[string]any{"email": " ANA.reset@acme.test "}).expect(t, http.StatusAccepted, "")
		if known.raw != unknown.raw {
			t.Fatalf("known %q, unknown %q", known.raw, unknown.raw)
		}
		msg := readMail(t, f.mailpit, email)
		if msg.From.Address != resetFrom || msg.Subject == "" {
			t.Fatalf("message = %+v", msg)
		}
		token = readResetToken(t, msg)
		if n := countMail(t, f.mailpit, "ghost@acme.test"); n != 0 {
			t.Fatalf("%d messages to an unknown email", n)
		}
	})
	t.Run("the policy keeps the link, the reset uses it up", func(t *testing.T) {
		bff.signIn(t, f, "password-reset/confirm", resetIP, map[string]any{"reset_token": token, "new_password": "short"}).expect(t, http.StatusBadRequest, "KAGI-0004")
		bff.signIn(t, f, "password-reset/confirm", resetIP, map[string]any{"reset_token": token, "new_password": resetPassword}).expect(t, http.StatusNoContent, "")
		bff.signIn(t, f, "password-reset/confirm", resetIP, map[string]any{"reset_token": token, "new_password": "Another Passphrase 2026"}).expect(t, http.StatusUnauthorized, "KAGI-0031")
		bff.signIn(t, f, "password-reset/confirm", resetIP, map[string]any{"reset_token": "never-issued", "new_password": resetPassword}).expect(t, http.StatusUnauthorized, "KAGI-0031")
	})
	t.Run("the old password and the old refresh token stop", func(t *testing.T) {
		bff.startSignIn(t, f, resetIP, email, userPassword, newPKCE()).expect(t, http.StatusUnauthorized, "KAGI-0014")
		if refreshed := bff.refreshFrom(t, f, session, resetIP); refreshed.AccessToken != "" || refreshed.Error == "" {
			t.Fatalf("the refresh token from before the reset still works: %+v", refreshed)
		}
		step := bff.startSignIn(t, f, resetIP, email, resetPassword, newPKCE()).expect(t, http.StatusOK, "")
		if step.body["next"] != "mfa" {
			t.Fatalf("step = %s", step.raw)
		}
	})
	t.Run("audit takes the assertion IP", func(t *testing.T) {
		checkResetAudit(t, f, adminToken)
	})
}

// signInWithTOTP enrols the person's second factor on its first sign-in and answers the console's session.
func signInWithTOTP(t *testing.T, f startedFork, bff consoleBFF, email, password string) consoleSession {
	t.Helper()
	session, _ := enrolWithTOTP(t, f, bff, email, password)
	return session
}

// enrolWithTOTP is signInWithTOTP that also answers the secret of the second factor.
func enrolWithTOTP(t *testing.T, f startedFork, bff consoleBFF, email, password string) (consoleSession, string) {
	t.Helper()
	p := newPKCE()
	step := bff.startSignIn(t, f, resetIP, email, password, p).expect(t, http.StatusOK, "")
	if step.body["next"] != "mfa_setup" {
		t.Fatalf("step = %s", step.raw)
	}
	flow := step.body["flow_token"]
	setup := bff.signIn(t, f, "mfa/setup", resetIP, map[string]any{"flow_token": flow, "type": "app"}).expect(t, http.StatusOK, "")
	secret, _ := setup.body["secret"].(string)
	done := bff.signIn(t, f, "mfa/confirm", resetIP, map[string]any{"flow_token": flow, "passcode": readTOTP(t, secret)}).expect(t, http.StatusOK, "")
	return bff.finishSignIn(t, f, done, p), secret
}

func checkResetAudit(t *testing.T, f startedFork, adminToken string) {
	t.Helper()
	var audit struct {
		Data []struct {
			Action string `json:"action"`
			Result string `json:"result"`
			Origin struct {
				IP string `json:"ip"`
			} `json:"origin"`
		} `json:"data"`
	}
	callAPI(t, f.api, adminToken, http.MethodGet, "/v1/audit?limit=100", "", http.StatusOK, &audit)
	seen := map[string]bool{}
	for _, entry := range audit.Data {
		if entry.Action != "signin.password_reset_requested" && entry.Action != "signin.password_reset" {
			continue
		}
		seen[entry.Action] = true
		if entry.Origin.IP != resetIP || entry.Result != "success" {
			t.Fatalf("%s: ip %q, result %q", entry.Action, entry.Origin.IP, entry.Result)
		}
	}
	if !seen["signin.password_reset_requested"] || !seen["signin.password_reset"] {
		t.Fatalf("resets audited: %v", seen)
	}
}

// TestPasswordResetThroughThePlatformProviderEndToEnd is the BYOC installation: the reset links go through the email
// provider the platform tenant sets through /v1, never Kumi's from the environment, and only once it exists.
func TestPasswordResetThroughThePlatformProviderEndToEnd(t *testing.T) {
	ctx := context.Background()
	bff := startConsoleBFF(t)
	f := startForkWith(t, ctx, forkOptions{env: append(resetEnv("platform"), "KAGI_CONSOLE_JWKS_URI="+bff.jwks, "KUMI_INSTALLATION=byoc", "KAGI_KANRI_SECRET=")})
	platformToken := waitForToken(t, f.idp, f.platform.String()+".admin", platformSecret, "kagi:policies:write kagi:users:read")
	const rootEmail = "root@example.com"

	if got := bff.signIn(t, f, "discover", resetIP, map[string]any{"email": rootEmail}).expect(t, http.StatusOK, ""); got.body["password_reset"] != false {
		t.Fatalf("discover without the platform's provider = %s", got.raw)
	}
	callAPI(t, f.api, platformToken, http.MethodPut, "/v1/password-recovery", `{"enabled":true}`, http.StatusConflict, nil)
	provider := `{"host":"` + f.mailpit.host + `","port":` + strconv.Itoa(f.mailpit.smtpPort) + `,"from_address":"` + platformFrom + `","from_name":"Customer","tls":"starttls"}`
	operator := enterOperator(t, f, bff)
	callKagiAs(t, f, operator, http.MethodPut, "/v1/messaging/email", provider, http.StatusOK, nil)
	checkNoRouteOnCustomers(t, f, operator)
	callAPI(t, f.api, platformToken, http.MethodPut, "/v1/password-recovery", `{"enabled":true}`, http.StatusOK, nil)
	if got := bff.signIn(t, f, "discover", resetIP, map[string]any{"email": "ghost@acme.test"}).expect(t, http.StatusOK, ""); got.body["password_reset"] != true {
		t.Fatalf("discover with the platform's provider = %s", got.raw)
	}

	bff.signIn(t, f, "password-reset", resetIP, map[string]any{"email": rootEmail}).expect(t, http.StatusAccepted, "")
	msg := readMail(t, f.mailpit, rootEmail)
	if msg.From.Address != platformFrom {
		t.Fatalf("the link went from %q, not the platform's provider", msg.From.Address)
	}
	bff.signIn(t, f, "password-reset/confirm", resetIP, map[string]any{"reset_token": readResetToken(t, msg), "new_password": resetPassword}).
		expect(t, http.StatusNoContent, "")
	bff.startSignIn(t, f, resetIP, rootEmail, resetPassword, newPKCE()).expect(t, http.StatusOK, "")
}

// checkNoRouteOnCustomers follows ADR 42: the installation of one customer has no other tenant to act on.
func checkNoRouteOnCustomers(t *testing.T, f startedFork, operator personAPI) {
	t.Helper()
	tenant := "/v1/tenants/" + f.platform.String()
	for path, method := range map[string]string{
		tenant: http.MethodPut, tenant + "/invitations": http.MethodPost, tenant + "/identity-domains/acme.test/release": http.MethodPost,
	} {
		var absent problemCode
		callKagiAs(t, f, operator, method, path, `{}`, http.StatusNotFound, &absent)
		if absent.Code != string(errs.NotFound.Code) {
			t.Errorf("%s %s = %+v", method, path, absent)
		}
	}
}
