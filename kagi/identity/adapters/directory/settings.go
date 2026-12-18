package directory

import (
	"context"
	"maps"
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/object"
)

const (
	categoryEmail   = "Email"
	categorySMS     = "SMS"
	typeSMTP        = "Default"
	typeHTTPSMS     = "Custom HTTP SMS"
	sslImplicit     = "Enable"
	sslStartTLS     = "Disable"
	ruleAll         = "All"
	testSubject     = "Kagi test message"
	testContent     = "This is a test message from Kagi. Your email provider works."
	testCode        = "000000"
	policyMixedCase = "Aa123"
	policySpecial   = "SpecialChar"
	policyNoRepeat  = "NoRepeat"
)

const (
	codeSubject = "Your verification code"
	codeContent = `<p>%{user.friendlyName},</p><p>Your verification code is <strong>%s</strong>. It expires in 10 minutes.</p>` +
		`<p>If you did not ask for it, ignore this message.</p>`
)

func categoryOf(channel domain.MessagingChannel) string {
	if channel == domain.ChannelSMS {
		return categorySMS
	}
	return categoryEmail
}

func (d *Directory) findMessaging(tenantID ids.UUID, channel domain.MessagingChannel) (*object.Provider, error) {
	provider, err := object.GetProvider(buildID(domain.BuildMessagingKey(tenantID, channel)))
	if err != nil {
		return nil, err
	}
	if provider == nil || provider.Category != categoryOf(channel) {
		return nil, errs.Newf(errs.NotFound, "%s provider not found", channel)
	}
	return provider, nil
}

func (d *Directory) FindMessagingProvider(_ context.Context, tenantID ids.UUID, channel domain.MessagingChannel) (domain.MessagingProvider, error) {
	provider, err := d.findMessaging(tenantID, channel)
	if err != nil {
		return domain.MessagingProvider{}, err
	}
	return parseMessaging(tenantID, channel, provider), nil
}

func (d *Directory) SaveMessagingProvider(_ context.Context, p domain.MessagingProvider) error {
	if err := checkMessagingHost(p); err != nil {
		return err
	}
	name := domain.BuildMessagingKey(p.TenantID, p.Channel)
	existing, err := object.GetProvider(buildID(name))
	if err != nil {
		return err
	}
	if existing == nil {
		created := &object.Provider{Owner: adminOwner, Name: name, CreatedTime: formatTime(p.UpdatedAt), Category: categoryOf(p.Channel)}
		applyMessaging(created, p)
		if _, err = object.AddProvider(created); err != nil {
			return err
		}
	} else {
		applyMessaging(existing, p)
		if _, err = object.UpdateProvider(existing.GetId(), existing); err != nil {
			return err
		}
	}
	return d.updateConsole(p.TenantID, func(console *object.Application) {
		if !slices.ContainsFunc(console.Providers, func(item *object.ProviderItem) bool { return item.Name == name }) {
			console.Providers = append(console.Providers, &object.ProviderItem{Owner: adminOwner, Name: name, Rule: ruleAll})
		}
	})
}

func (d *Directory) DeleteMessagingProvider(_ context.Context, tenantID ids.UUID, channel domain.MessagingChannel) error {
	provider, err := d.findMessaging(tenantID, channel)
	if err != nil {
		return err
	}
	err = d.updateConsole(tenantID, func(console *object.Application) {
		console.Providers = slices.DeleteFunc(console.Providers, func(item *object.ProviderItem) bool { return item.Name == provider.Name })
	})
	if err != nil {
		return err
	}
	_, err = object.DeleteProvider(provider)
	return err
}

func (d *Directory) SendTestMessage(_ context.Context, tenantID ids.UUID, channel domain.MessagingChannel, to string) error {
	provider, err := d.findMessaging(tenantID, channel)
	if err != nil {
		return err
	}
	if channel == domain.ChannelSMS {
		return object.SendSms(provider, testCode, to)
	}
	return object.SendEmail(provider, testSubject, testContent, []string{to}, provider.ClientSecret2)
}

func checkMessagingHost(p domain.MessagingProvider) error {
	field, host := "host", p.Email.Host
	if p.Channel == domain.ChannelSMS {
		field, host = "endpoint", p.SMS.Endpoint
	}
	if err := object.CheckKumiMessagingHost(host); err != nil {
		return errs.New(errs.ValidationFailed, "the request has invalid fields").WithFields(errs.FieldError{
			Field: field, Code: errs.InvalidField.Code, Message: "must resolve to a public address: " + err.Error(),
		})
	}
	return nil
}

// applyMessaging writes Kagi's fields and keeps the stored secrets the provider leaves empty.
func applyMessaging(o *object.Provider, p domain.MessagingProvider) {
	if p.Channel == domain.ChannelSMS {
		s := p.SMS
		o.Type, o.Endpoint, o.Method, o.IssuerUrl = typeHTTPSMS, s.Endpoint, s.Method, s.ContentType
		o.TemplateCode, o.BodyTemplate = s.MessageTemplate, s.BodyTemplate
		if len(s.Headers) > 0 {
			o.HttpHeaders = maps.Clone(s.Headers)
		}
		return
	}
	e := p.Email
	o.Type, o.Host, o.Port, o.ClientId, o.ClientId2, o.ClientSecret2 = typeSMTP, e.Host, e.Port, e.Username, e.FromAddress, e.FromName
	o.Title, o.Content = codeSubject, codeContent
	o.SslMode = sslStartTLS
	if e.TLS == domain.TLSImplicit {
		o.SslMode = sslImplicit
	}
	if e.Password != "" {
		o.ClientSecret = e.Password
	}
}

func parseMessaging(tenantID ids.UUID, channel domain.MessagingChannel, o *object.Provider) domain.MessagingProvider {
	p := domain.MessagingProvider{TenantID: tenantID, Channel: channel}
	if channel == domain.ChannelSMS {
		headers := make(map[string]string, len(o.HttpHeaders))
		for name := range o.HttpHeaders {
			headers[name] = ""
		}
		p.SMS = domain.SMSSettings{
			Endpoint: o.Endpoint, Method: o.Method, ContentType: o.IssuerUrl, MessageTemplate: o.TemplateCode,
			BodyTemplate: o.BodyTemplate, Headers: headers,
		}
		return p
	}
	tls := domain.TLSStartTLS
	if o.SslMode == sslImplicit {
		tls = domain.TLSImplicit
	}
	p.Email = domain.EmailSettings{
		Host: o.Host, Port: o.Port, Username: o.ClientId, FromAddress: o.ClientId2, FromName: o.ClientSecret2, TLS: tls,
	}
	return p
}

func (d *Directory) findConsole(tenantID ids.UUID) (*object.Application, error) {
	console, err := object.GetApplication(buildID(domain.BuildConsoleAppName(tenantID)))
	if err != nil {
		return nil, err
	}
	if console == nil || console.Organization != tenantID.String() {
		return nil, errs.Newf(errs.NotFound, "the console of tenant %s not found", tenantID)
	}
	return console, nil
}

// updateConsole changes the tenant's console app and stores its sign-in items with the recovery as it is, so a
// console with a provider never falls back to the upstream default of showing "Forgot password?".
func (d *Directory) updateConsole(tenantID ids.UUID, change func(*object.Application)) error {
	console, err := d.findConsole(tenantID)
	if err != nil {
		return err
	}
	enabled, err := object.IsKumiPasswordRecoveryStored(console.Owner, console.Name)
	if err != nil {
		return err
	}
	object.SetKumiPasswordRecovery(console, enabled)
	change(console)
	_, err = object.UpdateApplication(console.GetId(), console, true, lang, nil)
	return err
}

func (d *Directory) FindPasswordRecovery(_ context.Context, tenantID ids.UUID) (domain.PasswordRecovery, error) {
	console, err := d.findConsole(tenantID)
	if err != nil {
		return domain.PasswordRecovery{}, err
	}
	enabled, err := object.IsKumiPasswordRecoveryStored(console.Owner, console.Name)
	return domain.PasswordRecovery{Enabled: enabled}, err
}

func (d *Directory) SavePasswordRecovery(_ context.Context, tenantID ids.UUID, recovery domain.PasswordRecovery) error {
	return d.updateConsole(tenantID, func(console *object.Application) {
		object.SetKumiPasswordRecovery(console, recovery.Enabled)
	})
}

func (d *Directory) FindBranding(_ context.Context, tenantID ids.UUID) (domain.Branding, error) {
	console, err := d.findConsole(tenantID)
	if err != nil {
		return domain.Branding{}, err
	}
	b := domain.Branding{
		DisplayName: console.Title, LogoURL: console.Logo, LogoDarkURL: console.LogoDark, FaviconURL: console.Favicon,
		BackgroundURL: console.FormBackgroundUrl,
	}
	if console.ThemeData != nil && console.ThemeData.IsEnabled {
		b.PrimaryColor = console.ThemeData.ColorPrimary
	}
	return b, nil
}

func (d *Directory) SaveBranding(_ context.Context, tenantID ids.UUID, b domain.Branding) error {
	return d.updateConsole(tenantID, func(console *object.Application) {
		console.Title, console.Logo, console.LogoDark, console.Favicon = b.DisplayName, b.LogoURL, b.LogoDarkURL, b.FaviconURL
		console.FormBackgroundUrl = b.BackgroundURL
		console.ThemeData = nil
		if b.PrimaryColor != "" {
			console.ThemeData = &object.ThemeData{ThemeType: "default", ColorPrimary: b.PrimaryColor, BorderRadius: 6, IsEnabled: true}
		}
	})
}

func (d *Directory) findOrganization(tenantID ids.UUID) (*object.Organization, error) {
	org, err := object.GetOrganization(buildID(tenantID.String()))
	if err != nil {
		return nil, err
	}
	if org == nil {
		return nil, errs.Newf(errs.NotFound, "organization %s not found", tenantID)
	}
	return org, nil
}

func (d *Directory) FindPasswordPolicy(_ context.Context, tenantID ids.UUID) (domain.PasswordPolicy, error) {
	org, err := d.findOrganization(tenantID)
	if err != nil {
		return domain.PasswordPolicy{}, err
	}
	return domain.PasswordPolicy{
		MinLength:                kumi.ReadMinLength(org.PasswordOptions),
		RequireMixedCaseAndDigit: slices.Contains(org.PasswordOptions, policyMixedCase),
		RequireSpecial:           slices.Contains(org.PasswordOptions, policySpecial),
		ForbidRepeatedCharacters: slices.Contains(org.PasswordOptions, policyNoRepeat),
		MaxAgeDays:               org.PasswordExpireDays,
	}, nil
}

func (d *Directory) SavePasswordPolicy(_ context.Context, tenantID ids.UUID, policy domain.PasswordPolicy) error {
	org, err := d.findOrganization(tenantID)
	if err != nil {
		return err
	}
	org.PasswordOptions = buildPasswordOptions(policy)
	org.PasswordExpireDays = policy.MaxAgeDays
	_, err = object.UpdateOrganization(buildID(org.Name), org, true, lang)
	return err
}

func buildPasswordOptions(policy domain.PasswordPolicy) []string {
	options := []string{kumi.BuildMinLengthOption(policy.MinLength)}
	for option, on := range map[string]bool{policyMixedCase: policy.RequireMixedCaseAndDigit, policySpecial: policy.RequireSpecial, policyNoRepeat: policy.ForbidRepeatedCharacters} {
		if on {
			options = append(options, option)
		}
	}
	slices.Sort(options[1:])
	return options
}

func (d *Directory) CheckPassword(_ context.Context, tenantID ids.UUID, username, password string) (string, error) {
	org, err := d.findOrganization(tenantID)
	if err != nil {
		return "", err
	}
	return object.CheckPasswordComplexityByOrg(org, password, lang, username), nil
}
