package directory

import (
	"context"
	"log/slog"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/object"
)

// Where the reset links go out from (KAGI_PASSWORD_RESET_EMAIL): never, Kumi's own SMTP server of the SaaS from the
// environment, or the email provider of the platform tenant, which a BYOC customer sets through PUT
// /v1/messaging/email. One source per installation: the other is never read.
const (
	ResetEmailOff      = "off"
	ResetEmailEnv      = "env"
	ResetEmailPlatform = "platform"

	resetProviderName = "kumi-password-reset"
)

// PasswordResetMailer implements domain.PasswordResetMailer with the engine's email provider and its SendEmail.
type PasswordResetMailer struct {
	source   string
	env      *object.Provider
	platform ids.UUID
	logger   *slog.Logger
	send     func(provider *object.Provider, email domain.PasswordResetEmail) error
}

var _ domain.PasswordResetMailer = (*PasswordResetMailer)(nil)

// NewPasswordResetMailer sends through smtp with the env source, or through the platform tenant's provider.
func NewPasswordResetMailer(source string, smtp domain.EmailSettings, platform ids.UUID, logger *slog.Logger) *PasswordResetMailer {
	m := &PasswordResetMailer{source: source, platform: platform, logger: logger, send: sendResetEmail}
	if source == ResetEmailEnv {
		m.env = buildResetProvider(smtp)
	}
	return m
}

// buildResetProvider is Kumi's own SMTP server as the engine's provider of the installation: an "admin" provider that
// is no tenant's, so its host may be private.
func buildResetProvider(smtp domain.EmailSettings) *object.Provider {
	provider := &object.Provider{Owner: adminOwner, Name: resetProviderName, Category: categoryEmail}
	applyMessaging(provider, domain.MessagingProvider{Channel: domain.ChannelEmail, Email: smtp})
	return provider
}

func sendResetEmail(provider *object.Provider, email domain.PasswordResetEmail) error {
	return object.SendEmail(provider, email.Subject, email.HTML, email.Text, []string{email.To}, provider.ClientSecret2)
}

func (m *PasswordResetMailer) findProvider() (*object.Provider, error) {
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

func (m *PasswordResetMailer) HasPasswordResetProvider(_ context.Context) (bool, error) {
	provider, err := m.findProvider()
	return provider != nil, err
}

func (m *PasswordResetMailer) SendPasswordReset(ctx context.Context, email domain.PasswordResetEmail) error {
	provider, err := m.findProvider()
	if err != nil {
		return err
	}
	if provider == nil {
		return errs.New(errs.NotFound, "the installation has no email provider for the reset links")
	}
	ctx = context.WithoutCancel(ctx)
	go func() {
		if err := m.send(provider, email); err != nil {
			m.logger.ErrorContext(ctx, "the password reset email was not delivered", "provider", provider.Name, "error", err)
		}
	}()
	return nil
}
