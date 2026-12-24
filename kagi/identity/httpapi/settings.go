package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
)

type emailProviderBody struct {
	Host        string    `json:"host" minLength:"1" maxLength:"200" doc:"SMTP server; a private address needs KAGI_MESSAGING_PRIVATE_HOSTS"`
	Port        int       `json:"port" minimum:"1" maximum:"65535"`
	Username    string    `json:"username,omitempty" maxLength:"100"`
	FromAddress string    `json:"from_address" format:"email" maxLength:"100"`
	FromName    string    `json:"from_name,omitempty" maxLength:"100"`
	TLS         string    `json:"tls" enum:"starttls,tls" doc:"starttls upgrades the connection; tls opens it over TLS (port 465)"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type emailProviderOutput struct {
	Body emailProviderBody
}

type saveEmailProviderInput struct {
	Body struct {
		Host        string `json:"host" minLength:"1" maxLength:"200" doc:"SMTP server; a private address needs KAGI_MESSAGING_PRIVATE_HOSTS"`
		Port        int    `json:"port" minimum:"1" maximum:"65535"`
		Username    string `json:"username,omitempty" maxLength:"100"`
		Password    string `json:"password,omitempty" maxLength:"200" doc:"Write only; left out, the stored one stays"`
		FromAddress string `json:"from_address" format:"email" maxLength:"100"`
		FromName    string `json:"from_name,omitempty" maxLength:"100"`
		TLS         string `json:"tls" enum:"starttls,tls"`
	}
}

type smsProviderBody struct {
	Endpoint        string    `json:"endpoint" doc:"The gateway URL; a private address needs KAGI_MESSAGING_PRIVATE_HOSTS"`
	Method          string    `json:"method" enum:"POST,PUT,GET"`
	ContentType     string    `json:"content_type,omitempty"`
	MessageTemplate string    `json:"message_template" doc:"The text sent, with %s where the code goes"`
	BodyTemplate    string    `json:"body_template,omitempty" doc:"The request body, with {phoneNumber}, {phoneNumberNoPlus}, {code} and {content}"`
	AuthHeaderName  string    `json:"auth_header_name,omitempty" doc:"The header that carries the gateway credential; its value is never answered"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type smsProviderOutput struct {
	Body smsProviderBody
}

type saveSMSProviderInput struct {
	Body struct {
		Endpoint        string `json:"endpoint" maxLength:"200" pattern:"^https?://[^\\s]+$"`
		Method          string `json:"method" enum:"POST,PUT,GET"`
		ContentType     string `json:"content_type,omitempty" enum:"application/json,application/x-www-form-urlencoded,text/plain"`
		MessageTemplate string `json:"message_template" minLength:"1" maxLength:"200" pattern:"%s" doc:"The text sent, with %s where the code goes"`
		BodyTemplate    string `json:"body_template,omitempty" maxLength:"500"`
		AuthHeaderName  string `json:"auth_header_name,omitempty" maxLength:"100" pattern:"^[A-Za-z0-9-]+$"`
		AuthHeaderValue string `json:"auth_header_value,omitempty" maxLength:"200" doc:"Write only; left out, the stored one stays"`
	}
}

type testMessageInput struct {
	Body struct {
		To string `json:"to" minLength:"1" maxLength:"100" doc:"An email address or a phone number in E.164, by channel"`
	}
}

type systemSettingsBody struct {
	TimeZone string `json:"time_zone" maxLength:"100" doc:"IANA zone the console shows the tenant's dates in; America/Sao_Paulo until the tenant chooses"`
}

type systemSettingsOutput struct {
	Body systemSettingsBody
}

type updateSystemSettingsInput struct {
	Body systemSettingsBody
}

type allowlistEntryBody struct {
	CIDR  string `json:"cidr" maxLength:"50" doc:"A network, at least /8 for IPv4 and /32 for IPv6"`
	Label string `json:"label,omitempty" maxLength:"100"`
	Key   string `json:"key" enum:"console,api" doc:"console lets the tenant's people in, api its apps"`
}

type ipAllowlistBody struct {
	Entries []allowlistEntryBody `json:"entries" maxItems:"100" doc:"A key without entries lets every IP in"`
}

type ipAllowlistOutput struct {
	Body ipAllowlistBody
}

type replaceIPAllowlistInput struct {
	Body ipAllowlistBody
}

func toIPAllowlist(allowlist domain.IPAllowlist) ipAllowlistBody {
	out := ipAllowlistBody{Entries: []allowlistEntryBody{}}
	for _, e := range allowlist {
		out.Entries = append(out.Entries, allowlistEntryBody{CIDR: e.CIDR, Label: e.Label, Key: string(e.Key)})
	}
	return out
}

type mfaPolicyBody struct {
	MFA string `json:"mfa" enum:"required,optional" doc:"required asks the second factor at sign-in and step-up; optional asks it of nobody, also of who enrolled one, but in a sign-in with step_up"`
}

type mfaPolicyOutput struct {
	Body mfaPolicyBody
}

type updateMFAPolicyInput struct {
	Body mfaPolicyBody
}

type signInPolicyOutput struct {
	Body struct {
		SSO              string   `json:"sso" enum:"required,optional" doc:"required: the people sign in only through the tenant's provider, except the emergency access"`
		BreakGlass       []string `json:"break_glass" nullable:"false" doc:"Ids of the people with the emergency access"`
		PasswordsToClear int      `json:"passwords_to_clear" doc:"How many passwords saving required makes unusable: every person without the emergency mark"`
	}
}

type updateSignInPolicyInput struct {
	Body struct {
		SSO string `json:"sso" enum:"required,optional"`
	}
}

type passwordRecoveryBody struct {
	Enabled bool `json:"enabled" doc:"Lets the tenant's people ask the console for a reset link, which the installation's email provider sends"`
}

type passwordRecoveryOutput struct {
	Body passwordRecoveryBody
}

type updatePasswordRecoveryInput struct {
	Body passwordRecoveryBody
}

type brandingFields struct {
	DisplayName   string `json:"display_name,omitempty" maxLength:"100" doc:"The name the console shows for the tenant"`
	FaviconURL    string `json:"favicon_url,omitempty" maxLength:"200" pattern:"^https://[^\\s]+$"`
	BackgroundURL string `json:"background_url,omitempty" maxLength:"200" pattern:"^https://[^\\s]+$"`
	PrimaryColor  string `json:"primary_color,omitempty" pattern:"^#[0-9a-fA-F]{6}$"`
}

type logoBody struct {
	Version     string `json:"version" doc:"The sha256 of the PNG; put it in the logo's URL, which is then cached for good"`
	ContentType string `json:"content_type" enum:"image/png"`
	Width       int    `json:"width"`
	Height      int    `json:"height"`
}

type brandingBody struct {
	DisplayName   string    `json:"display_name,omitempty" maxLength:"100" doc:"The name the console shows for the tenant"`
	Logo          *logoBody `json:"logo,omitempty" doc:"The logo for a light background, at GET /v1/branding/logo/light; absent, the console shows the name"`
	LogoDark      *logoBody `json:"logo_dark,omitempty" doc:"The logo for a dark background, at GET /v1/branding/logo/dark"`
	LogoUpload    bool      `json:"logo_upload" doc:"false when the installation has no KAGI_BRANDING_BUCKET: no logo is shown and PUT /v1/branding/logo answers 409"`
	FaviconURL    string    `json:"favicon_url,omitempty" maxLength:"200" pattern:"^https://[^\\s]+$"`
	BackgroundURL string    `json:"background_url,omitempty" maxLength:"200" pattern:"^https://[^\\s]+$"`
	PrimaryColor  string    `json:"primary_color,omitempty" pattern:"^#[0-9a-fA-F]{6}$"`
}

type brandingOutput struct {
	Body brandingBody
}

type updateBrandingInput struct {
	Body brandingFields
}

type passwordPolicyBody struct {
	MinLength                int  `json:"min_length" minimum:"1" maximum:"128" doc:"Never below the installation floor, KAGI_MIN_PASSWORD_LENGTH"`
	RequireMixedCaseAndDigit bool `json:"require_mixed_case_and_digit"`
	RequireSpecial           bool `json:"require_special"`
	ForbidRepeatedCharacters bool `json:"forbid_repeated_characters"`
	MaxAgeDays               int  `json:"max_age_days" minimum:"0" maximum:"365" doc:"0 never expires"`
}

type passwordPolicyOutput struct {
	Body passwordPolicyBody
}

type updatePasswordPolicyInput struct {
	Body passwordPolicyBody
}

type signingKeyBody struct {
	KID         string     `json:"kid"`
	Status      string     `json:"status" enum:"signing,previous,pending,retired"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
	ActivatedAt *time.Time `json:"activated_at,omitempty"`
}

type signingKeyListOutput struct {
	Body struct {
		Data []signingKeyBody `json:"data"`
	}
}

type rotationOutput struct {
	Body struct {
		KID string `json:"kid" doc:"The new version; it signs after the activation delay"`
	}
}

func (r registrar) registerMessaging() {
	register(r, operation{
		id: "getEmailProvider", method: http.MethodGet, path: "/v1/messaging/email", summary: "Get the email provider", tag: tagMessaging,
		scope: "kagi:messaging:read", surface: surfaceQuery, errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, _ *struct{}) (*emailProviderOutput, error) {
		provider, err := r.uc.Queries.GetMessagingProvider(ctx, domain.ChannelEmail)
		if err != nil {
			return nil, err
		}
		return &emailProviderOutput{Body: toEmailProvider(provider)}, nil
	})
	register(r, operation{
		id: "saveEmailProvider", method: http.MethodPut, path: "/v1/messaging/email", summary: "Create or replace the email provider",
		description: "An SMTP server. The host must resolve to a public address unless the installation allows private ones. " + signInChangeDescription,
		tag:         tagMessaging, scope: "kagi:messaging:write", surface: surfaceWrite, errors: []errs.Definition{errcodes.ScopeNotHeld},
	}, func(ctx context.Context, in *saveEmailProviderInput) (*emailProviderOutput, error) {
		b := in.Body
		provider, err := r.uc.SaveMessagingProvider.Execute(ctx, command.SaveMessagingProviderInput{
			Actor: readActor(ctx), Provider: domain.MessagingProvider{Channel: domain.ChannelEmail, Email: domain.EmailSettings{
				Host: b.Host, Port: b.Port, Username: b.Username, Password: b.Password, FromAddress: b.FromAddress, FromName: b.FromName, TLS: b.TLS,
			}},
		})
		if err != nil {
			return nil, err
		}
		return &emailProviderOutput{Body: toEmailProvider(provider)}, nil
	})
	register(r, operation{
		id: "getSmsProvider", method: http.MethodGet, path: "/v1/messaging/sms", summary: "Get the SMS provider", tag: tagMessaging,
		scope: "kagi:messaging:read", surface: surfaceQuery, errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, _ *struct{}) (*smsProviderOutput, error) {
		provider, err := r.uc.Queries.GetMessagingProvider(ctx, domain.ChannelSMS)
		if err != nil {
			return nil, err
		}
		return &smsProviderOutput{Body: toSMSProvider(provider)}, nil
	})
	register(r, operation{
		id: "saveSmsProvider", method: http.MethodPut, path: "/v1/messaging/sms", summary: "Create or replace the SMS provider",
		description: "An HTTP gateway. The endpoint must resolve to a public address unless the installation allows private ones. " + signInChangeDescription,
		tag:         tagMessaging, scope: "kagi:messaging:write", surface: surfaceWrite, errors: []errs.Definition{errcodes.ScopeNotHeld},
	}, func(ctx context.Context, in *saveSMSProviderInput) (*smsProviderOutput, error) {
		b := in.Body
		if b.AuthHeaderValue != "" && b.AuthHeaderName == "" {
			return nil, invalidField("body.auth_header_name", "is required with auth_header_value")
		}
		var headers map[string]string
		if b.AuthHeaderName != "" && b.AuthHeaderValue != "" {
			headers = map[string]string{b.AuthHeaderName: b.AuthHeaderValue}
		}
		provider, err := r.uc.SaveMessagingProvider.Execute(ctx, command.SaveMessagingProviderInput{
			Actor: readActor(ctx), Provider: domain.MessagingProvider{Channel: domain.ChannelSMS, SMS: domain.SMSSettings{
				Endpoint: b.Endpoint, Method: b.Method, ContentType: b.ContentType, MessageTemplate: b.MessageTemplate,
				BodyTemplate: b.BodyTemplate, Headers: headers,
			}},
		})
		if err != nil {
			return nil, err
		}
		return &smsProviderOutput{Body: toSMSProvider(provider)}, nil
	})
	for _, channel := range []domain.MessagingChannel{domain.ChannelEmail, domain.ChannelSMS} {
		r.registerMessagingChannel(channel)
	}
}

func (r registrar) registerMessagingChannel(channel domain.MessagingChannel) {
	name, title := "Email", "email"
	if channel == domain.ChannelSMS {
		name, title = "Sms", "SMS"
	}
	path := "/v1/messaging/" + string(channel)
	register(r, operation{
		id: "delete" + name + "Provider", method: http.MethodDelete, path: path, summary: "Remove the " + title + " provider",
		description: signInChangeDescription, tag: tagMessaging, scope: "kagi:messaging:write", surface: surfaceWrite, status: http.StatusNoContent,
		errors: []errs.Definition{errs.NotFound, errcodes.ScopeNotHeld},
	}, func(ctx context.Context, _ *struct{}) (*noContent, error) {
		return nil, r.uc.DeleteMessagingProvider.Execute(ctx, command.MessagingChannelInput{Actor: readActor(ctx), Channel: channel})
	})
	register(r, operation{
		id: "test" + name + "Provider", method: http.MethodPost, path: path + "/test", summary: "Send a test message through the " + title + " provider",
		description: signInChangeDescription, tag: tagMessaging, scope: "kagi:messaging:write", surface: surfaceWrite, status: http.StatusNoContent,
		errors: []errs.Definition{errs.NotFound, errcodes.ScopeNotHeld, errcodes.MessagingDeliveryFailed},
	}, func(ctx context.Context, in *testMessageInput) (*noContent, error) {
		return nil, r.uc.TestMessagingProvider.Execute(ctx, command.TestMessagingProviderInput{Actor: readActor(ctx), Channel: channel, To: in.Body.To})
	})
}

func (r registrar) registerLoginSettings() {
	register(r, operation{
		id: "getPasswordRecovery", method: http.MethodGet, path: "/v1/password-recovery", summary: "Get the password recovery of the console",
		tag: tagLogin, scope: "kagi:policies:read", surface: surfaceQuery,
	}, func(ctx context.Context, _ *struct{}) (*passwordRecoveryOutput, error) {
		recovery, err := r.uc.Queries.GetPasswordRecovery(ctx)
		if err != nil {
			return nil, err
		}
		return &passwordRecoveryOutput{Body: passwordRecoveryBody{Enabled: recovery.Enabled}}, nil
	})
	register(r, operation{
		id: "updatePasswordRecovery", method: http.MethodPut, path: "/v1/password-recovery", summary: "Turn the password recovery on or off",
		description: "Turning it on needs the installation's email provider (KAGI_PASSWORD_RESET_EMAIL); a tenant's own provider does not send reset links.",
		tag:         tagLogin, scope: "kagi:policies:write", surface: surfaceWrite,
		errors: []errs.Definition{errcodes.RecoveryWithoutProvider},
	}, func(ctx context.Context, in *updatePasswordRecoveryInput) (*passwordRecoveryOutput, error) {
		recovery, err := r.uc.UpdatePasswordRecovery.Execute(ctx, command.UpdatePasswordRecoveryInput{
			Actor: readActor(ctx), Recovery: domain.PasswordRecovery{Enabled: in.Body.Enabled},
		})
		if err != nil {
			return nil, err
		}
		return &passwordRecoveryOutput{Body: passwordRecoveryBody{Enabled: recovery.Enabled}}, nil
	})
	register(r, operation{
		id: "getSystemSettings", method: http.MethodGet, path: "/v1/system-settings", summary: "Get the system settings of the tenant",
		description: "Any token of a usable tenant may read it: every screen of the console shows dates in the tenant's zone.",
		tag:         tagLogin, surface: surfaceQuery, open: "Every screen of the console shows dates in the zone of the tenant.",
	}, func(ctx context.Context, _ *struct{}) (*systemSettingsOutput, error) {
		settings, err := r.uc.Queries.GetSystemSettings(ctx)
		if err != nil {
			return nil, err
		}
		return &systemSettingsOutput{Body: systemSettingsBody{TimeZone: settings.TimeZone}}, nil
	})
	register(r, operation{
		id: "updateSystemSettings", method: http.MethodPut, path: "/v1/system-settings", summary: "Replace the system settings of the tenant",
		tag: tagLogin, scope: "kagi:policies:write", surface: surfaceWrite,
	}, func(ctx context.Context, in *updateSystemSettingsInput) (*systemSettingsOutput, error) {
		settings, err := r.uc.UpdateSystemSettings.Execute(ctx, command.UpdateSystemSettingsInput{
			Actor: readActor(ctx), Settings: domain.SystemSettings{TimeZone: in.Body.TimeZone},
		})
		if err != nil {
			return nil, err
		}
		return &systemSettingsOutput{Body: systemSettingsBody{TimeZone: settings.TimeZone}}, nil
	})
	r.registerIPAllowlist()
	r.registerMFAPolicy()
}

func (r registrar) registerIPAllowlist() {
	register(r, operation{
		id: "getIpAllowlist", method: http.MethodGet, path: "/v1/ip-allowlist", summary: "Get the IP allowlist of the tenant",
		tag: tagLogin, scope: "kagi:allowlist:read", surface: surfaceQuery,
	}, func(ctx context.Context, _ *struct{}) (*ipAllowlistOutput, error) {
		allowlist, err := r.uc.Queries.GetIPAllowlist(ctx)
		if err != nil {
			return nil, err
		}
		return &ipAllowlistOutput{Body: toIPAllowlist(allowlist)}, nil
	})
	register(r, operation{
		id: "replaceIpAllowlist", method: http.MethodPut, path: "/v1/ip-allowlist", summary: "Replace the IP allowlist of the tenant",
		description: "Kagi applies the console key at the console sign-in (the browser's IP of the BFF's assertion) and at the " +
			"refresh, and the api key at client_credentials, refusing with ip_not_allowed; the console's BFF applies the console " +
			"key to every call of the session. An app cannot save an api key that leaves its own IP out.",
		tag: tagLogin, scope: "kagi:allowlist:write", surface: surfaceWrite, errors: []errs.Definition{errcodes.AllowlistLocksOut},
	}, func(ctx context.Context, in *replaceIPAllowlistInput) (*ipAllowlistOutput, error) {
		entries := make(domain.IPAllowlist, 0, len(in.Body.Entries))
		for _, e := range in.Body.Entries {
			entries = append(entries, domain.AllowlistEntry{CIDR: e.CIDR, Label: e.Label, Key: domain.AllowlistKey(e.Key)})
		}
		allowlist, err := r.uc.ReplaceIPAllowlist.Execute(ctx, command.ReplaceIPAllowlistInput{Actor: readActor(ctx), Allowlist: entries})
		if err != nil {
			return nil, err
		}
		return &ipAllowlistOutput{Body: toIPAllowlist(allowlist)}, nil
	})
}

func (r registrar) registerMFAPolicy() {
	register(r, operation{
		id: "getMfaPolicy", method: http.MethodGet, path: "/v1/mfa-policy", summary: "Get the second factor policy of the tenant",
		tag: tagLogin, scope: "kagi:policies:read", surface: surfaceQuery,
	}, func(ctx context.Context, _ *struct{}) (*mfaPolicyOutput, error) {
		policy, err := r.uc.Queries.GetMFAPolicy(ctx)
		if err != nil {
			return nil, err
		}
		return &mfaPolicyOutput{Body: mfaPolicyBody{MFA: string(policy)}}, nil
	})
	register(r, operation{
		id: "updateMfaPolicy", method: http.MethodPut, path: "/v1/mfa-policy", summary: "Turn the second factor of the tenant on or off",
		description: "Required by default. Turning it off needs a token with amr mfa and is refused in the platform tenant; " +
			"off, the console sign-in ends at the password (next done) unless it sends step_up, the step_up scopes ask nothing, the " +
			"fresh_mfa ones still ask, and the people's tokens carry " +
			"kumi_mfa optional, which lets the products take their money calls without amr mfa, still bound to DPoP. Turning it on " +
			"asks the second factor of everyone again from their next sign-in. " + signInChangeDescription,
		tag: tagLogin, scope: "kagi:policies:write", surface: surfaceWrite, errors: []errs.Definition{errcodes.MFARequired, errcodes.ScopeNotHeld, errcodes.MFAPolicyLocked},
	}, func(ctx context.Context, in *updateMFAPolicyInput) (*mfaPolicyOutput, error) {
		policy, err := r.uc.UpdateMFAPolicy.Execute(ctx, command.UpdateMFAPolicyInput{Actor: readActor(ctx), Policy: domain.MFAPolicy(in.Body.MFA)})
		if err != nil {
			return nil, err
		}
		return &mfaPolicyOutput{Body: mfaPolicyBody{MFA: string(policy)}}, nil
	})
	register(r, operation{
		id: "getSignInPolicy", method: http.MethodGet, path: "/v1/sign-in-policy", summary: "Get the SSO policy of the tenant",
		tag: tagLogin, scope: "kagi:policies:read", surface: surfaceQuery,
	}, func(ctx context.Context, _ *struct{}) (*signInPolicyOutput, error) {
		policy, err := r.uc.Queries.GetSignInPolicy(ctx)
		if err != nil {
			return nil, err
		}
		return toSignInPolicy(policy), nil
	})
	register(r, operation{
		id: "updateSignInPolicy", method: http.MethodPut, path: "/v1/sign-in-policy", summary: "Require SSO of the tenant's people or not",
		description: "required needs a provider on the console, a verified domain and an active tenant-admin with the emergency mark " +
			"and the second factor (sso_policy_locked otherwise), and makes the password of every person without the mark unusable " +
			"at once, each one in the audit: discover then answers password false, the password sign-in and the recovery serve " +
			"only the emergency access, which always asks the second factor. Back to optional, those people need a new password, " +
			"by recovery or a temporary one. Deleting the console's last provider turns it back to optional. " +
			signInChangeDescription,
		tag: tagLogin, scope: "kagi:policies:write", surface: surfaceWrite, errors: []errs.Definition{errcodes.ScopeNotHeld, errcodes.SSOPolicyLocked},
	}, func(ctx context.Context, in *updateSignInPolicyInput) (*signInPolicyOutput, error) {
		_, err := r.uc.UpdateSignInPolicy.Execute(ctx, command.UpdateSignInPolicyInput{Actor: readActor(ctx), SSO: domain.SSOPolicy(in.Body.SSO)})
		if err != nil {
			return nil, err
		}
		policy, err := r.uc.Queries.GetSignInPolicy(ctx)
		if err != nil {
			return nil, err
		}
		return toSignInPolicy(policy), nil
	})
	register(r, operation{
		id: "getPasswordPolicy", method: http.MethodGet, path: "/v1/password-policy", summary: "Get the password policy",
		tag: tagLogin, scope: "kagi:policies:read", surface: surfaceQuery,
	}, func(ctx context.Context, _ *struct{}) (*passwordPolicyOutput, error) {
		policy, err := r.uc.Queries.GetPasswordPolicy(ctx)
		if err != nil {
			return nil, err
		}
		return &passwordPolicyOutput{Body: toPasswordPolicy(policy)}, nil
	})
	register(r, operation{
		id: "updatePasswordPolicy", method: http.MethodPut, path: "/v1/password-policy", summary: "Replace the password policy",
		description: "The same rule applies to the API and to the login pages; it is checked when a password is set.",
		tag:         tagLogin, scope: "kagi:policies:write", surface: surfaceWrite,
	}, func(ctx context.Context, in *updatePasswordPolicyInput) (*passwordPolicyOutput, error) {
		b := in.Body
		policy, err := r.uc.UpdatePasswordPolicy.Execute(ctx, command.UpdatePasswordPolicyInput{Actor: readActor(ctx), Policy: domain.PasswordPolicy{
			MinLength: b.MinLength, RequireMixedCaseAndDigit: b.RequireMixedCaseAndDigit, RequireSpecial: b.RequireSpecial,
			ForbidRepeatedCharacters: b.ForbidRepeatedCharacters, MaxAgeDays: b.MaxAgeDays,
		}})
		if err != nil {
			return nil, err
		}
		return &passwordPolicyOutput{Body: toPasswordPolicy(policy)}, nil
	})
	register(r, operation{
		id: "getBranding", method: http.MethodGet, path: "/v1/branding", summary: "Get the brand of the tenant",
		description: "The console shows the tenant's name and logo once the person signed in; the console's sign-in page stays " +
			"Kumi's, as it knows the tenant only after the email (ADR 32). Any token of a usable tenant may read it.",
		tag: tagLogin, surface: surfaceQuery, open: "The console shows the brand to every person of the tenant.",
	}, func(ctx context.Context, _ *struct{}) (*brandingOutput, error) {
		branding, err := r.uc.Queries.GetBranding(ctx)
		if err != nil {
			return nil, err
		}
		return &brandingOutput{Body: toBranding(branding, r.uc.Logos.IsUploadOn())}, nil
	})
	register(r, operation{
		id: "updateBranding", method: http.MethodPut, path: "/v1/branding", summary: "Replace the brand of the tenant",
		description: "Empty fields fall back to the defaults; the logos stay as they are.",
		tag:         tagLogin, scope: "kagi:branding:write", surface: surfaceWrite,
	}, func(ctx context.Context, in *updateBrandingInput) (*brandingOutput, error) {
		b := in.Body
		branding, err := r.uc.UpdateBranding.Execute(ctx, command.UpdateBrandingInput{Actor: readActor(ctx), Branding: domain.Branding{
			DisplayName: b.DisplayName, FaviconURL: b.FaviconURL, BackgroundURL: b.BackgroundURL, PrimaryColor: b.PrimaryColor,
		}})
		if err != nil {
			return nil, err
		}
		return &brandingOutput{Body: toBranding(branding, r.uc.Logos.IsUploadOn())}, nil
	})
}

func (r registrar) registerKeys() {
	register(r, operation{
		id: "listSigningKeys", method: http.MethodGet, path: "/v1/keys", summary: "List the access token signing keys",
		tag: tagKeys, scope: "kagi:keys:read", surface: surfaceQuery,
	}, func(ctx context.Context, _ *struct{}) (*signingKeyListOutput, error) {
		list, err := r.uc.SigningKeys.List(ctx)
		if err != nil {
			return nil, err
		}
		out := &signingKeyListOutput{}
		out.Body.Data = mapList(list, toSigningKey)
		return out, nil
	})
	register(r, operation{
		id: "rotateSigningKey", method: http.MethodPost, path: "/v1/keys/rotate", summary: "Rotate the signing key now",
		description: "The new version is published at once and signs after the activation delay; " +
			"a key provider that does not rotate answers 409.",
		tag: tagKeys, scope: "kagi:keys:write", surface: surfaceWrite, status: http.StatusAccepted,
		errors: []errs.Definition{errcodes.KeyProviderCannotRotate},
	}, func(ctx context.Context, _ *struct{}) (*rotationOutput, error) {
		kid, err := r.uc.SigningKeys.Rotate(ctx, command.RotateSigningKeyInput{Actor: readActor(ctx)})
		if err != nil {
			return nil, err
		}
		out := &rotationOutput{}
		out.Body.KID = kid
		return out, nil
	})
}

func toEmailProvider(p domain.MessagingProvider) emailProviderBody {
	e := p.Email
	return emailProviderBody{
		Host: e.Host, Port: e.Port, Username: e.Username, FromAddress: e.FromAddress, FromName: e.FromName, TLS: e.TLS,
		UpdatedAt: toTimestamp(p.UpdatedAt),
	}
}

func toSMSProvider(p domain.MessagingProvider) smsProviderBody {
	s := p.SMS
	out := smsProviderBody{
		Endpoint: s.Endpoint, Method: s.Method, ContentType: s.ContentType, MessageTemplate: s.MessageTemplate,
		BodyTemplate: s.BodyTemplate, UpdatedAt: toTimestamp(p.UpdatedAt),
	}
	for name := range s.Headers {
		out.AuthHeaderName = name
	}
	return out
}

func toPasswordPolicy(p domain.PasswordPolicy) passwordPolicyBody {
	return passwordPolicyBody{
		MinLength: p.MinLength, RequireMixedCaseAndDigit: p.RequireMixedCaseAndDigit, RequireSpecial: p.RequireSpecial,
		ForbidRepeatedCharacters: p.ForbidRepeatedCharacters, MaxAgeDays: p.MaxAgeDays,
	}
}

// toBranding leaves the logos out when the upload is off: without a bucket there is no file to show.
func toBranding(b domain.Branding, logoUpload bool) brandingBody {
	out := brandingBody{
		DisplayName: b.DisplayName, LogoUpload: logoUpload, FaviconURL: b.FaviconURL, BackgroundURL: b.BackgroundURL, PrimaryColor: b.PrimaryColor,
	}
	if logoUpload {
		out.Logo, out.LogoDark = toLogo(b.Logo), toLogo(b.LogoDark)
	}
	return out
}

func toLogo(l *domain.Logo) *logoBody {
	if l == nil {
		return nil
	}
	return &logoBody{Version: l.Version, ContentType: domain.LogoContentType, Width: l.Width, Height: l.Height}
}

func toSigningKey(k domain.SigningKey) signingKeyBody {
	out := signingKeyBody{KID: k.KID, Status: string(k.Status)}
	if k.PublishedAt != nil {
		t := toTimestamp(*k.PublishedAt)
		out.PublishedAt = &t
	}
	if k.ActivatedAt != nil {
		t := toTimestamp(*k.ActivatedAt)
		out.ActivatedAt = &t
	}
	return out
}

func toSignInPolicy(policy query.SignInPolicy) *signInPolicyOutput {
	out := &signInPolicyOutput{}
	out.Body.SSO, out.Body.PasswordsToClear = string(policy.SSO), policy.PasswordsToClear
	out.Body.BreakGlass = make([]string, 0, len(policy.BreakGlass))
	for _, id := range policy.BreakGlass {
		out.Body.BreakGlass = append(out.Body.BreakGlass, id.String())
	}
	return out
}
