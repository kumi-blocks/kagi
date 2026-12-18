package command_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const newPassword = "a brand new passphrase"

// newResetEnv is a tenant whose recovery is on, in an installation that sends reset links.
func newResetEnv(t *testing.T, ana identitytest.SignInPerson) signInEnv {
	t.Helper()
	env := newSignInEnv(t, ana)
	env.Mailer.Sends = true
	if err := env.Directory.SavePasswordRecovery(context.Background(), identitytest.TenantID, domain.PasswordRecovery{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	return env
}

func (e signInEnv) requestReset(email string, client domain.SignInClient) error {
	return command.NewRequestPasswordReset(e.Deps).Execute(context.Background(), command.RequestPasswordResetInput{Client: client, Email: email})
}

func (e signInEnv) confirmReset(token, password string) error {
	return command.NewConfirmPasswordReset(e.Deps).Execute(context.Background(), command.ConfirmPasswordResetInput{
		Client: browser, Token: token, NewPassword: password,
	})
}

// readResetToken answers the token of the last link sent, as the console reads it from the page's fragment.
func (e signInEnv) readResetToken(t *testing.T) string {
	t.Helper()
	if len(e.Mailer.Sent) == 0 {
		t.Fatal("no reset link sent")
	}
	_, token, ok := strings.Cut(e.Mailer.Sent[len(e.Mailer.Sent)-1].Text, "/reset-password#token=")
	if !ok {
		t.Fatalf("no link in %q", e.Mailer.Sent[len(e.Mailer.Sent)-1].Text)
	}
	return strings.Fields(token)[0]
}

func TestRequestPasswordResetSendsTheLinkToTheOnePersonWithTheEmail(t *testing.T) {
	env := newResetEnv(t, identitytest.SignInPerson{})

	if err := env.requestReset(" ANA@acme.test ", browser); err != nil {
		t.Fatal(err)
	}
	if len(env.Mailer.Sent) != 1 {
		t.Fatalf("sent = %+v", env.Mailer.Sent)
	}
	sent := env.Mailer.Sent[0]
	link := "https://console.kumi.test/reset-password#token=" + env.readResetToken(t)
	if sent.To != anaEmail || !strings.Contains(sent.Text, link) || !strings.Contains(sent.HTML, `href="`+link+`"`) || !strings.Contains(sent.Text, "30 minutes") {
		t.Fatalf("sent = %+v", sent)
	}
	reset := env.SignIns.Resets[0]
	if reset.TenantID != identitytest.TenantID || reset.UserID != anaID || reset.ClientIP != browser.IP || !reset.ExpiresAt.Equal(identitytest.Start.Add(30*time.Minute)) {
		t.Fatalf("reset = %+v", reset)
	}
	if string(reset.TokenHash) == env.readResetToken(t) || len(reset.TokenHash) != 32 {
		t.Fatal("the token is kept, not its hash")
	}
	if got := env.countAudit(domain.ActionPasswordResetAsked, domain.ResultSuccess); got != 1 {
		t.Fatalf("requests audited = %d", got)
	}
}

func TestRequestPasswordResetAnswersAlikeAndSendsNothingWhenNoLinkMayGo(t *testing.T) {
	cases := map[string]func(env signInEnv) string{
		"unknown email": func(signInEnv) string { return "ghost@acme.test" },
		"disabled person": func(env signInEnv) string {
			env.ana.Disabled = true
			return anaEmail
		},
		"repeated email": func(env signInEnv) string {
			env.SignIn.AddPerson(identitytest.SignInPerson{Account: domain.SignInAccount{TenantID: identitytest.PlatformID, UserID: adminID}, Email: anaEmail})
			return anaEmail
		},
		"recovery off": func(env signInEnv) string {
			_ = env.Directory.SavePasswordRecovery(context.Background(), identitytest.TenantID, domain.PasswordRecovery{})
			return anaEmail
		},
		"no installation provider": func(env signInEnv) string {
			env.Mailer.Sends = false
			return anaEmail
		},
		"suspended tenant": func(env signInEnv) string {
			tenant := env.Store.Tenants[identitytest.TenantID]
			tenant.Status = domain.StatusSuspended
			env.Store.Tenants[identitytest.TenantID] = tenant
			return anaEmail
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			env := newResetEnv(t, identitytest.SignInPerson{})
			if err := env.requestReset(prepare(env), browser); err != nil {
				t.Fatalf("err = %v, want the same answer as a sent link", err)
			}
			if len(env.Mailer.Sent) != 0 || len(env.SignIns.Resets) != 0 {
				t.Fatalf("sent = %+v, resets = %+v", env.Mailer.Sent, env.SignIns.Resets)
			}
		})
	}
}

func TestRequestPasswordResetSendsOnlySomeLinksToAnEmailInAWindow(t *testing.T) {
	env := newResetEnv(t, identitytest.SignInPerson{})
	limit := env.Deps.Settings.PasswordReset.EmailRequests

	for i := range limit + 2 {
		if err := env.requestReset(anaEmail, domain.SignInClient{IP: fmt.Sprintf("198.51.100.%d", 50+i)}); err != nil {
			t.Fatal(err)
		}
	}
	if len(env.Mailer.Sent) != limit || len(env.SignIns.Resets) != 1 {
		t.Fatalf("sent %d links and kept %d, want %d and only the last", len(env.Mailer.Sent), len(env.SignIns.Resets), limit)
	}
	env.Clock.Advance(env.Deps.Settings.PasswordReset.EmailWindow + time.Second)
	if err := env.requestReset(anaEmail, browser); err != nil || len(env.Mailer.Sent) != limit+1 {
		t.Fatalf("after the window: err = %v, sent = %d", err, len(env.Mailer.Sent))
	}
}

func TestRequestPasswordResetLocksTheBrowserIP(t *testing.T) {
	env := newResetEnv(t, identitytest.SignInPerson{})
	for i := range env.Deps.Settings.SignIn.IPAttempts {
		if err := env.requestReset(fmt.Sprintf("p%d@acme.test", i), browser); err != nil {
			t.Fatal(err)
		}
	}
	expectCode(t, env.requestReset(anaEmail, browser), domain.ErrSignInLocked)
	if err := env.requestReset(anaEmail, domain.SignInClient{IP: "198.51.100.8"}); err != nil {
		t.Fatalf("another IP: %v", err)
	}
}

func TestRequestPasswordResetAuditsALinkTheProviderRefused(t *testing.T) {
	env := newResetEnv(t, identitytest.SignInPerson{})
	env.Mailer.Fail = errors.New("smtp refused")

	if err := env.requestReset(anaEmail, browser); err != nil {
		t.Fatal(err)
	}
	if got := env.countAudit(domain.ActionPasswordResetAsked, domain.ResultFailure); got != 1 {
		t.Fatalf("failed deliveries audited = %d", got)
	}
}

func TestConfirmPasswordResetSetsThePasswordOnceAndRevokesTheTokens(t *testing.T) {
	env := newResetEnv(t, identitytest.SignInPerson{MustChange: true})
	if err := env.requestReset(anaEmail, browser); err != nil {
		t.Fatal(err)
	}
	token := env.readResetToken(t)

	if err := env.confirmReset(token, newPassword); err != nil {
		t.Fatal(err)
	}
	if env.ana.Password != newPassword || env.ana.MustChange || env.ana.Resets != 1 {
		t.Fatalf("person = %+v", env.ana)
	}
	expectCode(t, env.confirmReset(token, "another new passphrase"), domain.ErrResetLinkExpired)
	if len(env.Store.Revocations) != 1 || env.Store.Revocations[0].Subject != anaID.String() || env.Store.Revocations[0].TenantID != identitytest.TenantID {
		t.Fatalf("revocations = %+v", env.Store.Revocations)
	}
	if got := env.countAudit(domain.ActionPasswordReset, domain.ResultSuccess); got != 1 {
		t.Fatalf("resets audited = %d", got)
	}
	if _, err := env.signIn(anaEmail, newPassword, browser); err != nil {
		t.Fatalf("sign-in with the new password: %v", err)
	}
}

func TestConfirmPasswordResetKeepsTheLinkWhenThePolicyRefusesThePassword(t *testing.T) {
	env := newResetEnv(t, identitytest.SignInPerson{})
	if err := env.requestReset(anaEmail, browser); err != nil {
		t.Fatal(err)
	}
	token := env.readResetToken(t)

	expectCode(t, env.confirmReset(token, "short"), domain.ErrPasswordPolicyViolation)
	expectCode(t, env.confirmReset(token, anaPassword), domain.ErrPasswordPolicyViolation)
	if len(env.SignIns.Resets) != 1 {
		t.Fatal("a refused password used the link up")
	}
	if err := env.confirmReset(token, newPassword); err != nil {
		t.Fatalf("the link after a refused password: %v", err)
	}
}

func TestConfirmPasswordResetRefusesAnExpiredReplacedOrUnknownLink(t *testing.T) {
	env := newResetEnv(t, identitytest.SignInPerson{})
	if err := env.requestReset(anaEmail, browser); err != nil {
		t.Fatal(err)
	}
	first := env.readResetToken(t)
	if err := env.requestReset(anaEmail, browser); err != nil {
		t.Fatal(err)
	}
	second := env.readResetToken(t)

	expectCode(t, env.confirmReset(first, newPassword), domain.ErrResetLinkExpired)
	expectCode(t, env.confirmReset("a token never issued", newPassword), domain.ErrResetLinkExpired)
	env.Clock.Advance(env.Deps.Settings.PasswordReset.TTL)
	expectCode(t, env.confirmReset(second, newPassword), domain.ErrResetLinkExpired)
	if env.ana.Resets != 0 {
		t.Fatal("a refused link set the password")
	}
}

func TestConfirmPasswordResetRefusesTheLinkOfADisabledPerson(t *testing.T) {
	env := newResetEnv(t, identitytest.SignInPerson{})
	if err := env.requestReset(anaEmail, browser); err != nil {
		t.Fatal(err)
	}
	env.ana.Disabled = true
	expectCode(t, env.confirmReset(env.readResetToken(t), newPassword), domain.ErrResetLinkExpired)
}

func TestConfirmPasswordResetClearsTheEmailLock(t *testing.T) {
	env := newResetEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})
	for range env.Deps.Settings.SignIn.EmailFailures {
		_, _ = env.signIn(anaEmail, "not the password", domain.SignInClient{IP: ids.NewV7().String()})
	}
	_, err := env.signIn(anaEmail, anaPassword, browser)
	expectCode(t, err, domain.ErrSignInLocked)

	if err = env.requestReset(anaEmail, browser); err != nil {
		t.Fatal(err)
	}
	if err = env.confirmReset(env.readResetToken(t), newPassword); err != nil {
		t.Fatal(err)
	}
	if _, err = env.signIn(anaEmail, newPassword, browser); err != nil {
		t.Fatalf("sign-in after the reset: %v", err)
	}
}

func TestConfirmPasswordResetCountsTheBrowserIP(t *testing.T) {
	env := newResetEnv(t, identitytest.SignInPerson{})
	for range env.Deps.Settings.SignIn.IPAttempts {
		expectCode(t, env.confirmReset("a token never issued", newPassword), domain.ErrResetLinkExpired)
	}
	expectCode(t, env.confirmReset("a token never issued", newPassword), domain.ErrSignInLocked)
}

func TestDiscoverSignInTellsWhetherTheInstallationSendsResetLinks(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{})
	uc := command.NewDiscoverSignIn(env.Deps)
	off, err := uc.Execute(context.Background(), command.DiscoverSignInInput{Client: browser, Email: anaEmail})
	if err != nil || off.PasswordReset {
		t.Fatalf("off = %+v, %v", off, err)
	}
	env.Mailer.Sends = true
	on, err := uc.Execute(context.Background(), command.DiscoverSignInInput{Client: browser, Email: "ghost@acme.test"})
	if err != nil || !on.PasswordReset {
		t.Fatalf("on = %+v, %v", on, err)
	}
}

func TestPurgeSignInsDeletesExpiredResetLinks(t *testing.T) {
	env := newResetEnv(t, identitytest.SignInPerson{})
	if err := env.requestReset(anaEmail, browser); err != nil {
		t.Fatal(err)
	}
	env.Clock.Advance(env.Deps.Settings.PasswordReset.EmailWindow + time.Second)
	if err := command.NewPurgeSignIns(env.Deps).Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.SignIns.Resets) != 0 || len(env.SignIns.Attempts) != 0 {
		t.Fatalf("resets = %d, attempts = %d", len(env.SignIns.Resets), len(env.SignIns.Attempts))
	}
}
