package domain

import (
	"context"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// PasswordReset is a "forgot password" link of the console (ADR 30 phase B): Kagi keeps only the hash of its token,
// the link signs nobody in, and the one reset it allows uses it up.
type PasswordReset struct {
	TokenHash []byte
	TenantID  ids.UUID
	UserID    ids.UUID
	ClientIP  string
	ExpiresAt time.Time
}

// PasswordResetSettings are the reset links' lifetime, how many an email gets in a window, and the console page
// they open, from the installation's configuration and never from the request.
type PasswordResetSettings struct {
	TTL           time.Duration
	EmailRequests int
	EmailWindow   time.Duration
	ConsoleURL    string
}

// BuildLink is the console page that sets the new password; the token goes in the fragment, which no server logs.
func (s PasswordResetSettings) BuildLink(token string) string {
	return strings.TrimSuffix(s.ConsoleURL, "/") + "/reset-password#token=" + token
}

// PasswordResetEmail is the message of a reset link, in plain text and in HTML.
type PasswordResetEmail struct {
	To      string
	Subject string
	Text    string
	HTML    string
}

// BuildPasswordResetEmail writes the reset message in English.
func BuildPasswordResetEmail(to, link string, ttl time.Duration) PasswordResetEmail {
	minutes := int(ttl.Minutes())
	text := fmt.Sprintf("Hello,\n\nSomeone asked to reset the password of your Kumi console account. Open the link below to choose "+
		"a new one. It works once and expires in %d minutes.\n\n%s\n\nIf you did not ask for it, ignore this message: your "+
		"password stays the same.\n", minutes, link)
	escaped := html.EscapeString(link)
	body := fmt.Sprintf(`<p>Hello,</p><p>Someone asked to reset the password of your Kumi console account. Open the link below to `+
		`choose a new one. It works once and expires in %d minutes.</p><p><a href="%s">Set a new password</a></p>`+
		`<p>If the button does not work, copy this address into your browser:<br>%s</p>`+
		`<p>If you did not ask for it, ignore this message: your password stays the same.</p>`, minutes, escaped, escaped)
	return PasswordResetEmail{To: to, Subject: "Reset your Kumi console password", Text: text, HTML: body}
}

// PasswordResetMailer sends the reset links through the installation's email provider, never a tenant's (ADR 30):
// Kumi's own in the SaaS, the one the BYOC customer sets in the platform tenant.
type PasswordResetMailer interface {
	// HasPasswordResetProvider says whether the installation sends reset links; the same for every email.
	HasPasswordResetProvider(ctx context.Context) (bool, error)
	// SendPasswordReset hands the message to the provider without waiting for it, so a known email answers in the
	// time of an unknown one; a failure of the delivery goes to the log.
	SendPasswordReset(ctx context.Context, email PasswordResetEmail) error
}
