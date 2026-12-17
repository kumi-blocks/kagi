package domain

import (
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

type MessagingChannel string

const (
	ChannelEmail MessagingChannel = "email"
	ChannelSMS   MessagingChannel = "sms"
)

// TLSStartTLS upgrades the connection when the server offers STARTTLS; TLSImplicit opens it over TLS (port 465).
const (
	TLSStartTLS = "starttls"
	TLSImplicit = "tls"
)

// EmailSettings is an SMTP server; Password empty on a save keeps the stored one.
type EmailSettings struct {
	Host        string
	Port        int
	Username    string
	Password    string
	FromAddress string
	FromName    string
	TLS         string
}

// SMSSettings is an HTTP gateway. MessageTemplate holds %s where the code goes; BodyTemplate, when set, is the
// request body with {phoneNumber}, {phoneNumberNoPlus}, {code} and {content}. Header values are secrets: a save
// with no headers keeps the stored ones.
type SMSSettings struct {
	Endpoint        string
	Method          string
	ContentType     string
	MessageTemplate string
	BodyTemplate    string
	Headers         map[string]string
}

// MessagingProvider is the one email or SMS provider of a tenant (ADR 14 §1), used by the login pages for the
// verification and recovery codes.
type MessagingProvider struct {
	TenantID  ids.UUID
	Channel   MessagingChannel
	Email     EmailSettings
	SMS       SMSSettings
	UpdatedAt time.Time
}

func BuildMessagingKey(tenantID ids.UUID, channel MessagingChannel) string {
	return tenantID.String() + "-msg-" + string(channel)
}

// PasswordRecovery is the self-service "forgot password" of the login pages (ADR 14 §2): the code goes by email or
// SMS, whichever the user typed, through the tenant's provider of that channel.
type PasswordRecovery struct {
	Enabled bool
}

// Branding is what the login pages of the tenant show (ADR 14 §3); empty fields fall back to the defaults.
type Branding struct {
	DisplayName   string
	LogoURL       string
	LogoDarkURL   string
	FaviconURL    string
	BackgroundURL string
	PrimaryColor  string
}

// PasswordPolicy is the password rule of the tenant, the same on the API and on the login pages (ADR 14 §4).
type PasswordPolicy struct {
	MinLength                int
	RequireMixedCaseAndDigit bool
	RequireSpecial           bool
	ForbidRepeatedCharacters bool
	MaxAgeDays               int
}

const (
	MaxPasswordLength = 128
	MaxPasswordAge    = 365
)

type SigningKeyStatus string

const (
	KeySigning  SigningKeyStatus = "signing"
	KeyPrevious SigningKeyStatus = "previous"
	KeyPending  SigningKeyStatus = "pending"
	KeyRetired  SigningKeyStatus = "retired"
)

// SigningKey is one version of the access token ring as the API lists it (ADR 14 §5).
type SigningKey struct {
	KID         string
	Status      SigningKeyStatus
	PublishedAt *time.Time
	ActivatedAt *time.Time
}
