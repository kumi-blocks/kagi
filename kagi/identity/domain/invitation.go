package domain

import (
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

type InvitationStatus string

const (
	// InvitationAwaiting has no link yet: a second operator confirms the email before it goes out.
	InvitationAwaiting  InvitationStatus = "awaiting_confirmation"
	InvitationPending   InvitationStatus = "pending"
	InvitationExpired   InvitationStatus = "expired"
	InvitationAccepted  InvitationStatus = "accepted"
	InvitationCancelled InvitationStatus = "cancelled"
	// InvitationClosed is the one nobody used before a person entered the tenant by another way.
	InvitationClosed InvitationStatus = "closed"
)

// Invitation is the platform's invitation to the first admin of a customer tenant (ADR 42 section 5). ID is also the id
// the person gets, who exists only once the link is accepted. Kagi keeps only the hash of the link's token, and a tenant
// has at most one invitation that is not cancelled.
type Invitation struct {
	ID          ids.UUID
	TenantID    ids.UUID
	Username    string
	DisplayName string
	Email       string
	// RequestedBy is the subject of the operator who asked for the invitation, and never of who confirms it.
	RequestedBy string
	RequestedAt time.Time
	TokenHash   []byte
	// SentBy is the subject of the operator who confirmed the invitation or sent the current link again. SentAt is zero
	// until then.
	SentBy string
	SentAt time.Time
	// ExpiresAt is when the current link stops working, or when the request does before there is a link.
	ExpiresAt   time.Time
	AcceptedAt  *time.Time
	CancelledAt *time.Time
}

func (i Invitation) IsSent() bool { return !i.SentAt.IsZero() }

// ReadStatus reads the invitation in a tenant that a person entered, or not yet.
func (i Invitation) ReadStatus(entered bool, now time.Time) InvitationStatus {
	switch {
	case i.CancelledAt != nil:
		return InvitationCancelled
	case i.AcceptedAt != nil:
		return InvitationAccepted
	case entered:
		return InvitationClosed
	case !now.Before(i.ExpiresAt):
		return InvitationExpired
	case !i.IsSent():
		return InvitationAwaiting
	default:
		return InvitationPending
	}
}

// InvitationSettings are how long an invitation's link works and the console page it opens, from the installation's
// configuration and never from the request.
type InvitationSettings struct {
	TTL        time.Duration
	ConsoleURL string
}

// BuildLink is the console page that accepts the invitation; the token goes in the fragment, which no server logs.
func (s InvitationSettings) BuildLink(token string) string {
	return strings.TrimSuffix(s.ConsoleURL, "/") + "/accept-invitation#token=" + token
}

// BuildInvitationEmail writes the invitation in English.
func BuildInvitationEmail(to, link string, ttl time.Duration) EmailMessage {
	hours := int(ttl.Hours())
	text := fmt.Sprintf("Hello,\n\nYou were invited to be the first administrator of your organization in the Kumi console. Open the "+
		"link below to choose your password. It works once and expires in %d hours.\n\n%s\n\nIf you were not expecting it, ignore "+
		"this message: nothing is created until the link is used.\n", hours, link)
	escaped := html.EscapeString(link)
	body := fmt.Sprintf(`<p>Hello,</p><p>You were invited to be the first administrator of your organization in the Kumi console. `+
		`Open the link below to choose your password. It works once and expires in %d hours.</p><p><a href="%s">Accept the invitation</a></p>`+
		`<p>If the button does not work, copy this address into your browser:<br>%s</p>`+
		`<p>If you were not expecting it, ignore this message: nothing is created until the link is used.</p>`, hours, escaped, escaped)
	return EmailMessage{To: to, Subject: "Your invitation to the Kumi console", Text: text, HTML: body}
}
