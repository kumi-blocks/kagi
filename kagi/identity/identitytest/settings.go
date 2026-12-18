package identitytest

import (
	"context"
	"fmt"
	"maps"
	"unicode/utf8"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// SentMessage is what SendTestMessage sent; the fake keeps them in order.
type SentMessage struct {
	TenantID ids.UUID
	Channel  domain.MessagingChannel
	To       string
}

type tenantSettings struct {
	messaging map[domain.MessagingChannel]domain.MessagingProvider
	recovery  domain.PasswordRecovery
	branding  domain.Branding
	policy    *domain.PasswordPolicy
}

func (c *Directory) settingsOf(tenantID ids.UUID) *tenantSettings {
	if c.settings == nil {
		c.settings = map[ids.UUID]*tenantSettings{}
	}
	s, ok := c.settings[tenantID]
	if !ok {
		s = &tenantSettings{messaging: map[domain.MessagingChannel]domain.MessagingProvider{}}
		c.settings[tenantID] = s
	}
	return s
}

func (c *Directory) FindMessagingProvider(_ context.Context, tenantID ids.UUID, channel domain.MessagingChannel) (domain.MessagingProvider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindMessagingProvider"); err != nil {
		return domain.MessagingProvider{}, err
	}
	p, ok := c.settingsOf(tenantID).messaging[channel]
	if !ok {
		return domain.MessagingProvider{}, errs.Newf(errs.NotFound, "%s provider not found", channel)
	}
	p.Email.Password = ""
	p.SMS.Headers = maps.Clone(p.SMS.Headers)
	for k := range p.SMS.Headers {
		p.SMS.Headers[k] = ""
	}
	return p, nil
}

func (c *Directory) SaveMessagingProvider(_ context.Context, provider domain.MessagingProvider) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SaveMessagingProvider"); err != nil {
		return err
	}
	s := c.settingsOf(provider.TenantID)
	if current, ok := s.messaging[provider.Channel]; ok {
		if provider.Email.Password == "" {
			provider.Email.Password = current.Email.Password
		}
		if len(provider.SMS.Headers) == 0 {
			provider.SMS.Headers = current.SMS.Headers
		}
	}
	s.messaging[provider.Channel] = provider
	return nil
}

func (c *Directory) DeleteMessagingProvider(_ context.Context, tenantID ids.UUID, channel domain.MessagingChannel) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("DeleteMessagingProvider"); err != nil {
		return err
	}
	s := c.settingsOf(tenantID)
	if _, ok := s.messaging[channel]; !ok {
		return errs.Newf(errs.NotFound, "%s provider not found", channel)
	}
	delete(s.messaging, channel)
	return nil
}

func (c *Directory) SendTestMessage(_ context.Context, tenantID ids.UUID, channel domain.MessagingChannel, to string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SendTestMessage"); err != nil {
		return err
	}
	c.Sent = append(c.Sent, SentMessage{TenantID: tenantID, Channel: channel, To: to})
	return nil
}

func (c *Directory) FindPasswordRecovery(_ context.Context, tenantID ids.UUID) (domain.PasswordRecovery, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settingsOf(tenantID).recovery, c.record("FindPasswordRecovery")
}

func (c *Directory) SavePasswordRecovery(_ context.Context, tenantID ids.UUID, recovery domain.PasswordRecovery) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SavePasswordRecovery"); err != nil {
		return err
	}
	c.settingsOf(tenantID).recovery = recovery
	return nil
}

func (c *Directory) FindBranding(_ context.Context, tenantID ids.UUID) (domain.Branding, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settingsOf(tenantID).branding, c.record("FindBranding")
}

func (c *Directory) SaveBranding(_ context.Context, tenantID ids.UUID, branding domain.Branding) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SaveBranding"); err != nil {
		return err
	}
	stored := &c.settingsOf(tenantID).branding
	branding.Logo, branding.LogoDark = stored.Logo, stored.LogoDark
	*stored = branding
	return nil
}

func (c *Directory) SaveLogo(_ context.Context, tenantID ids.UUID, variant domain.LogoVariant, logo *domain.Logo) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SaveLogo"); err != nil {
		return err
	}
	stored := &c.settingsOf(tenantID).branding
	if variant == domain.LogoDark {
		stored.LogoDark = logo
	} else {
		stored.Logo = logo
	}
	return nil
}

// FindPasswordPolicy answers the policy the organization got when it was created until the tenant saves one.
func (c *Directory) FindPasswordPolicy(_ context.Context, tenantID ids.UUID) (domain.PasswordPolicy, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindPasswordPolicy"); err != nil {
		return domain.PasswordPolicy{}, err
	}
	return c.readPolicy(tenantID), nil
}

func (c *Directory) readPolicy(tenantID ids.UUID) domain.PasswordPolicy {
	if p := c.settingsOf(tenantID).policy; p != nil {
		return *p
	}
	return domain.PasswordPolicy{MinLength: c.Orgs[tenantID].MinPasswordLength}
}

func (c *Directory) SavePasswordPolicy(_ context.Context, tenantID ids.UUID, policy domain.PasswordPolicy) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SavePasswordPolicy"); err != nil {
		return err
	}
	c.settingsOf(tenantID).policy = &policy
	return nil
}

// CheckPassword applies only the minimum length; the real rules are the identity provider's (object/kumi_password.go).
func (c *Directory) CheckPassword(_ context.Context, tenantID ids.UUID, _, password string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("CheckPassword"); err != nil {
		return "", err
	}
	if n := c.readPolicy(tenantID).MinLength; utf8.RuneCountInString(password) < n {
		return fmt.Sprintf("the password must have at least %d characters", n), nil
	}
	return "", nil
}
