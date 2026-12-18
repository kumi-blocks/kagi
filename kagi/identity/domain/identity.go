package domain

import (
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

const (
	AdminAppID   = "admin"
	ConsoleAppID = "console"
)

type AppKind string

const (
	AppKindConsole AppKind = "console"
	AppKindM2M     AppKind = "m2m"
)

// Organization is the tenant in the identity provider: its name is the tenant id (ADR-0031 §5).
type Organization struct {
	TenantID          ids.UUID
	DisplayName       string
	MinPasswordLength int
	// MFARequired is the second factor policy of a new organization; an existing one keeps the tenant's choice,
	// unless MFALocked, which the platform tenant is: its operators administer every customer (ADR 32).
	MFARequired bool
	MFALocked   bool
	// Enabled false makes the identity provider refuse new tokens and sign-ins of the tenant (suspension).
	Enabled bool
}

// MFAPolicy says whether the tenant's people sign in and step up with a second factor (ADR 32). Optional asks it of
// nobody, also of who enrolled one; tokens carry it signed in kumi_mfa.
type MFAPolicy string

const (
	MFAPolicyRequired MFAPolicy = "required"
	MFAPolicyOptional MFAPolicy = "optional"
)

// App is an application of a tenant in the identity provider: the console of its users or one M2M app.
type App struct {
	TenantID     ids.UUID
	AppID        string
	Kind         AppKind
	DisplayName  string
	ClientSecret string
	Scopes       []string
	Enabled      bool
	RedirectURIs []string
	Providers    []string
	Lockout      Lockout
	CreatedAt    time.Time
	// ClientJWKSURI makes a console authenticate with private_key_jwt by the keys at this address (ADR 29 point C).
	ClientJWKSURI string
	// EmitsName puts the user's display name in the console's tokens, as the OIDC name claim (ADR 27 point A).
	EmitsName bool
}

type Lockout struct {
	MaxFailedSignins int
	Duration         time.Duration
}

func BuildConsoleApp(tenantID ids.UUID, secret string, redirectURIs []string, lockout Lockout) App {
	return App{
		TenantID:     tenantID,
		AppID:        ConsoleAppID,
		Kind:         AppKindConsole,
		DisplayName:  "Console",
		ClientSecret: secret,
		Enabled:      true,
		RedirectURIs: redirectURIs,
		Lockout:      lockout,
		EmitsName:    true,
	}
}

// ApplyConsoleSettings gives an existing console what provisioning gives a new one: the name claim and, when the
// installation trusts the console's keys, those keys. An empty jwksURI keeps the console's authentication as it is.
// trustChanged says the keys changed, and changed that anything did.
func (a App) ApplyConsoleSettings(jwksURI string) (next App, trustChanged, changed bool) {
	next = a
	next.EmitsName = true
	if jwksURI != "" {
		next.ClientJWKSURI = jwksURI
	}
	trustChanged = next.ClientJWKSURI != a.ClientJWKSURI
	return next, trustChanged, trustChanged || !a.EmitsName
}

func BuildM2MApp(tenantID ids.UUID, appID, name, secret string, scopes []string) App {
	return App{TenantID: tenantID, AppID: appID, Kind: AppKindM2M, DisplayName: name, ClientSecret: secret, Scopes: NormalizeScopes(scopes), Enabled: true}
}

// Name is the application's name in the identity provider, unique across tenants.
func (a App) Name() string { return BuildAppName(a.TenantID, a.AppID) }

// ClientID is <tid>.<app_id> (ADR-0031 §3).
func (a App) ClientID() string { return a.TenantID.String() + "." + a.AppID }

func BuildAppName(tenantID ids.UUID, appID string) string { return tenantID.String() + "-" + appID }

func BuildConsoleAppName(tenantID ids.UUID) string { return BuildAppName(tenantID, ConsoleAppID) }

// ReadAppID answers the app id of an application name of the tenant, or false when it belongs to another tenant.
func ReadAppID(tenantID ids.UUID, name string) (string, bool) {
	return strings.CutPrefix(name, tenantID.String()+"-")
}

type User struct {
	ID                 ids.UUID
	TenantID           ids.UUID
	Username           string
	DisplayName        string
	Email              string
	Password           string
	Enabled            bool
	MFAEnrolled        bool
	Federated          bool
	Profiles           []string
	Scopes             []string
	EffectiveScopes    []string
	FailedSignins      int
	LastFailedSigninAt time.Time
	CreatedAt          time.Time
	// TemporaryPasswordExpiresAt is set while the user holds a temporary password Kagi issued: the first sign-in
	// must change it and it signs in no more once expired (ADR 29 point A). ActivatedAt is when the user changed it.
	TemporaryPasswordExpiresAt time.Time
	ActivatedAt                time.Time
}

// IsLocked mirrors the identity provider: enough failed sign-ins, the last one within the lockout.
func (u User) IsLocked(lockout Lockout, now time.Time) bool {
	if lockout.MaxFailedSignins <= 0 || u.FailedSignins < lockout.MaxFailedSignins {
		return false
	}
	return u.LastFailedSigninAt.IsZero() || now.Before(u.LastFailedSigninAt.Add(lockout.Duration))
}

// IdentityProvider is an OIDC provider of the tenant, attached to its console (ADR-0031 §5).
type IdentityProvider struct {
	TenantID         ids.UUID
	Name             string
	DisplayName      string
	Issuer           string
	ClientID         string
	ClientSecret     string
	AuthorizationURL string
	TokenURL         string
	UserinfoURL      string
	CreatedAt        time.Time
}

// ProviderKey is the provider's name in the identity provider, unique across tenants.
func (p IdentityProvider) ProviderKey() string { return BuildProviderKey(p.TenantID, p.Name) }

func BuildProviderKey(tenantID ids.UUID, name string) string {
	return tenantID.String() + "-idp-" + name
}

func ReadProviderName(tenantID ids.UUID, key string) (string, bool) {
	return strings.CutPrefix(key, tenantID.String()+"-idp-")
}
