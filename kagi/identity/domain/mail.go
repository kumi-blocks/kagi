package domain

import "context"

// EmailMessage is a message of Kagi to one person, in plain text and in HTML.
type EmailMessage struct {
	To      string
	Subject string
	Text    string
	HTML    string
}

// Mailer sends the console's links through the installation's email provider, never a tenant's (ADR 30): Kumi's own in
// the SaaS, the one the BYOC customer sets in the platform tenant.
type Mailer interface {
	// HasProvider says whether the installation sends email; the same for every address.
	HasProvider(ctx context.Context) (bool, error)
	// Send waits until the provider takes the message, and answers why it did not.
	Send(ctx context.Context, message EmailMessage) error
	// SendInBackground hands the message to the provider without waiting for it, so a known email answers in the time
	// of an unknown one; a failure of the delivery goes to the log.
	SendInBackground(ctx context.Context, message EmailMessage) error
}
