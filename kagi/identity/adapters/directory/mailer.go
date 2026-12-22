package directory

import (
	"context"
	"log/slog"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/object"
)

// Where the reset links and the invitations go out from (KAGI_PASSWORD_RESET_EMAIL): never, Kumi's own SMTP server of the SaaS from the
// environment, or the email provider of the platform tenant, which a BYOC customer sets through PUT
// /v1/messaging/email. One source per installation: the other is never read.
const (
	ResetEmailOff      = "off"
	ResetEmailEnv      = "env"
	ResetEmailPlatform = "platform"

	ownProviderName = "kumi-password-reset"

	sendTimeout = 15 * time.Second
)

// Mailer implements domain.Mailer with the engine's email provider and its SendEmail.
type Mailer struct {
	source   string
	env      *object.Provider
	platform ids.UUID
	logger   *slog.Logger
	timeout  time.Duration
	send     func(provider *object.Provider, email domain.EmailMessage) error
}

var _ domain.Mailer = (*Mailer)(nil)

// NewMailer sends through smtp with the env source, or through the platform tenant's provider.
func NewMailer(source string, smtp domain.EmailSettings, platform ids.UUID, logger *slog.Logger) *Mailer {
	m := &Mailer{source: source, platform: platform, logger: logger, timeout: sendTimeout, send: sendEmail}
	if source == ResetEmailEnv {
		m.env = buildOwnProvider(smtp)
	}
	return m
}

// buildOwnProvider is Kumi's own SMTP server as the engine's provider of the installation: an "admin" provider that
// is no tenant's, so its host may be private.
func buildOwnProvider(smtp domain.EmailSettings) *object.Provider {
	provider := &object.Provider{Owner: adminOwner, Name: ownProviderName, Category: categoryEmail}
	applyMessaging(provider, domain.MessagingProvider{Channel: domain.ChannelEmail, Email: smtp})
	return provider
}

func sendEmail(provider *object.Provider, email domain.EmailMessage) error {
	return object.SendEmail(provider, email.Subject, email.HTML, email.Text, []string{email.To}, provider.ClientSecret2)
}

func (m *Mailer) findProvider() (*object.Provider, error) {
	switch m.source {
	case ResetEmailEnv:
		return m.env, nil
	case ResetEmailPlatform:
		provider, err := findMessaging(m.platform, domain.ChannelEmail)
		if errs.HasCode(err, errs.NotFound) {
			return nil, nil
		}
		return provider, err
	}
	return nil, nil
}

func (m *Mailer) HasProvider(_ context.Context) (bool, error) {
	provider, err := m.findProvider()
	return provider != nil, err
}

func (m *Mailer) requireProvider() (*object.Provider, error) {
	provider, err := m.findProvider()
	if err == nil && provider == nil {
		err = errs.New(errs.NotFound, "the installation has no email provider")
	}
	return provider, err
}

// Send gives up after sendTimeout: the engine's send takes no context, so a server that hangs keeps only its goroutine.
func (m *Mailer) Send(ctx context.Context, message domain.EmailMessage) error {
	provider, err := m.requireProvider()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	sent := make(chan error, 1)
	go func() { sent <- m.send(provider, message) }()
	select {
	case err = <-sent:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Mailer) SendInBackground(ctx context.Context, message domain.EmailMessage) error {
	provider, err := m.requireProvider()
	if err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)
	go func() {
		if err := m.send(provider, message); err != nil {
			m.logger.ErrorContext(ctx, "the email was not delivered", "provider", provider.Name, "subject", message.Subject, "error", err)
		}
	}()
	return nil
}
