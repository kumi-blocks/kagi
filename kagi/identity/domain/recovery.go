package domain

import (
	"context"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// RecoveryWait is how long the link of a recovery waits before it works: the time any admin of the tenant has to cancel
// it (ADR 42 section 5).
const RecoveryWait = 72 * time.Hour

// RecoveryContact is who gets back in when a customer tenant loses its admins. Only the tenant's own people read the
// address.
type RecoveryContact struct {
	TenantID ids.UUID
	Email    string
	SetBy    string
	SetAt    time.Time
}

type RecoveryStatus string

const (
	// RecoveryWaiting has a link that does not work yet.
	RecoveryWaiting   RecoveryStatus = "waiting"
	RecoveryUsable    RecoveryStatus = "usable"
	RecoveryExpired   RecoveryStatus = "expired"
	RecoveryAccepted  RecoveryStatus = "accepted"
	RecoveryCancelled RecoveryStatus = "cancelled"
)

// Recovery is the invitation an operator starts for the recovery contact of a tenant, whose address the operator never
// sees. ID is also the id the person gets when the tenant has nobody with the address.
type Recovery struct {
	ID          ids.UUID
	TenantID    ids.UUID
	TokenHash   []byte
	RequestedBy string
	RequestedAt time.Time
	UsableAt    time.Time
	ExpiresAt   time.Time
	CancelledBy string
	CancelledAt *time.Time
	AcceptedAt  *time.Time
}

func (r Recovery) ReadStatus(now time.Time) RecoveryStatus {
	switch {
	case r.CancelledAt != nil:
		return RecoveryCancelled
	case r.AcceptedAt != nil:
		return RecoveryAccepted
	case !now.Before(r.ExpiresAt):
		return RecoveryExpired
	case now.Before(r.UsableAt):
		return RecoveryWaiting
	default:
		return RecoveryUsable
	}
}

// IsOpen says the link works or will work.
func (r Recovery) IsOpen(now time.Time) bool {
	status := r.ReadStatus(now)
	return status == RecoveryWaiting || status == RecoveryUsable
}

// RecoveryRepository keeps the recovery contact and the recoveries of each customer tenant, under its row level security.
type RecoveryRepository interface {
	FindRecoveryContact(ctx context.Context) (RecoveryContact, error)
	SaveRecoveryContact(ctx context.Context, contact RecoveryContact) error
	// DeleteRecoveryContact does not fail without a contact.
	DeleteRecoveryContact(ctx context.Context) error
	// FindLastRecovery answers the last recovery started in the tenant, open or not, or NotFound.
	FindLastRecovery(ctx context.Context) (Recovery, error)
	SaveRecovery(ctx context.Context, recovery Recovery) error
	// FindRecoveryByToken looks in every tenant: who opens the link says no tenant.
	FindRecoveryByToken(ctx context.Context, tokenHash []byte) (Recovery, error)
}

// BuildRecoveryLink is the console page that accepts the recovery; the token goes in the fragment, which no server logs.
func (s InvitationSettings) BuildRecoveryLink(token string) string {
	return strings.TrimSuffix(s.ConsoleURL, "/") + "/accept-recovery#token=" + token
}

func (s InvitationSettings) buildSecurityLink() string {
	return strings.TrimSuffix(s.ConsoleURL, "/") + "/?settings=security"
}

const emailTime = "2 January 2006, 15:04 UTC"

// BuildRecoveryContactEmail tells the person an organization counts on them.
func BuildRecoveryContactEmail(to string) EmailMessage {
	return buildNotice(to, "You are a recovery contact in the Kumi console",
		"An administrator of your organization registered this address as its recovery contact in the Kumi console. If the organization "+
			"loses every administrator, a link to get back in is sent here.",
		"There is nothing to do now. If you were not expecting it, tell your organization's administrator.")
}

// BuildRecoveryContactChangedEmail warns the former contact and the admins.
func BuildRecoveryContactChangedEmail(to string, removed bool) EmailMessage {
	change := "changed"
	if removed {
		change = "removed"
	}
	return buildNotice(to, "The recovery contact of your organization was "+change,
		"An administrator "+change+" the recovery contact of your organization in the Kumi console.",
		"If nobody in your organization did it, sign in and check the security page and who has access.")
}

// BuildRecoveryWarningEmail tells an admin that somebody else is about to get in, and until when to cancel it.
func (s InvitationSettings) BuildRecoveryWarningEmail(to string, usableAt time.Time) EmailMessage {
	return buildNotice(to, "Someone asked to recover the access to your organization",
		"Kumi was told that your organization lost the access to the Kumi console. A link was sent to the recovery contact an "+
			"administrator registered. It starts to work on "+usableAt.UTC().Format(emailTime)+", and whoever uses it becomes the administrator: "+
			"the access of the current administrators is turned off.",
		"If you still have access, cancel it in the console: "+s.buildSecurityLink())
}

// BuildRecoveryEmail has the link of the recovery contact.
func (s InvitationSettings) BuildRecoveryEmail(to, token string, usableAt, expiresAt time.Time) EmailMessage {
	link := s.BuildRecoveryLink(token)
	from, until := usableAt.UTC().Format(emailTime), expiresAt.UTC().Format(emailTime)
	intro := "You are the recovery contact of your organization in the Kumi console, and Kumi was asked to give the access back. Open the link " +
		"below to choose a password and become its administrator."
	when := fmt.Sprintf("The link works once, from %s to %s. Until it starts, any administrator of the organization can cancel it.", from, until)
	text := fmt.Sprintf("Hello,\n\n%s\n\n%s\n\n%s\n\nIf you were not expecting it, ignore this message and tell your organization.\n", intro, when, link)
	escaped := html.EscapeString(link)
	body := fmt.Sprintf(`<p>Hello,</p><p>%s</p><p>%s</p><p><a href="%s">Recover the access</a></p><p>If the button does not work, copy this address into `+
		`your browser:<br>%s</p><p>If you were not expecting it, ignore this message and tell your organization.</p>`, intro, when, escaped, escaped)
	return EmailMessage{To: to, Subject: "Recover the access to your organization in the Kumi console", Text: text, HTML: body}
}

// BuildRecoveryCancelledEmail tells the contact that the link no longer works.
func BuildRecoveryCancelledEmail(to string) EmailMessage {
	return buildNotice(to, "The recovery of your organization was cancelled",
		"The recovery of the access to your organization in the Kumi console was cancelled, and the link sent to you no longer works.",
		"If the organization still has nobody who can sign in, ask Kumi for a new one.")
}

// BuildRecoveryDoneEmail tells a former admin why their access ended.
func BuildRecoveryDoneEmail(to string) EmailMessage {
	return buildNotice(to, "The access to your organization was recovered",
		"The recovery contact of your organization is now its administrator in the Kumi console, and your access was turned off.",
		"If you should still have access, ask the new administrator to turn it on again.")
}

func buildNotice(to, subject string, paragraphs ...string) EmailMessage {
	text, body := "Hello,\n\n", "<p>Hello,</p>"
	for _, p := range paragraphs {
		text += p + "\n\n"
		body += "<p>" + html.EscapeString(p) + "</p>"
	}
	return EmailMessage{To: to, Subject: subject, Text: strings.TrimSuffix(text, "\n"), HTML: body}
}
