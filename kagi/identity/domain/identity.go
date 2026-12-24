package domain

import (
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

const (
	ConsoleAppID = "console"
	// RetiredAdminAppID is the app every tenant had before ADR 42, which the start deletes.
	RetiredAdminAppID = "admin"
)

type AppKind string

const (
	AppKindConsole AppKind = "console"
	AppKindM2M     AppKind = "m2m"
	// AppKindService is the app of a service of Kumi, which only the reconciliation of the services writes.
	AppKindService AppKind = "service"
	// AppKindConnection lets a service of Kumi act in the tenant it is in. A person of the tenant creates and deletes it, and
	// no route of the apps reaches it (ADR 43 section 7).
	AppKindConnection AppKind = "connection"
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

// App is an application of a tenant in the identity provider: the console of its users, one M2M app or, in the platform
// tenant, one service of Kumi.
type App struct {
	TenantID ids.UUID
	AppID    string
	Kind     AppKind
	// Service is the service of Kumi a service or a connection signs in; empty for the other kinds.
	Service      string
	DisplayName  string
	ClientSecret string
	// PreviousSecretExpiresAt is until when the secret from before the last rotation still works; zero without one.
	PreviousSecretExpiresAt time.Time
	Scopes                  []string
	Enabled                 bool
	RedirectURIs            []string
	Providers               []string
	Lockout                 Lockout
	CreatedAt               time.Time
	// ClientJWKSURI makes a console or a service authenticate with private_key_jwt by the keys at this address (ADR 29
	// point C, ADR 42 section 3).
	ClientJWKSURI string
	// EmitsName puts the user's display name in the console's tokens, as the OIDC name claim (ADR 27 point A).
	EmitsName bool
}

// DefaultSecretOverlap is the one of the signing secrets of Nagare.
const DefaultSecretOverlap = 24 * time.Hour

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
	// BreakGlass keeps the person's password when the tenant requires SSO (ADR 34 point 4).
	BreakGlass bool
}

// IsLocked mirrors the identity provider: enough failed sign-ins, the last one within the lockout.
func (u User) IsLocked(lockout Lockout, now time.Time) bool {
	if lockout.MaxFailedSignins <= 0 || u.FailedSignins < lockout.MaxFailedSignins {
		return false
	}
	return u.LastFailedSigninAt.IsZero() || now.Before(u.LastFailedSigninAt.Add(lockout.Duration))
}

// IdentityProvider is a provider of the tenant its people sign in with, attached to its console (ADR 31, ADR 32).
// An oidc provider has the issuer and the endpoints its discovery document answered; google and microsoft have
// their endpoints in the identity provider, and microsoft names the ID of the customer's directory, the tid its id
// tokens must carry (ADR 34).
type IdentityProvider struct {
	TenantID         ids.UUID
	Name             string
	Type             IdentityProviderType
	DisplayName      string
	Issuer           string
	ClientID         string
	ClientSecret     string
	DirectoryID      string
	AuthorizationURL string
	TokenURL         string
	UserinfoURL      string
	CreatedAt        time.Time
}

type IdentityProviderType string

const (
	ProviderTypeOIDC      IdentityProviderType = "oidc"
	ProviderTypeGoogle    IdentityProviderType = "google"
	ProviderTypeMicrosoft IdentityProviderType = "microsoft"
)

// IdentityProviderField is a field the admin fills for a type of provider.
type IdentityProviderField struct {
	Name     string
	Required bool
	// Secret fields are written and never answered.
	Secret bool
}

// IdentityProviderKind is a type of provider Kagi federates and the fields it asks for.
type IdentityProviderKind struct {
	Type        IdentityProviderType
	DisplayName string
	Fields      []IdentityProviderField
}

var identityProviderKinds = []IdentityProviderKind{
	{Type: ProviderTypeOIDC, DisplayName: "OpenID Connect", Fields: []IdentityProviderField{
		{Name: "issuer", Required: true}, {Name: "client_id", Required: true}, {Name: "client_secret", Required: true, Secret: true},
	}},
	{Type: ProviderTypeGoogle, DisplayName: "Google", Fields: []IdentityProviderField{
		{Name: "client_id", Required: true}, {Name: "client_secret", Required: true, Secret: true},
	}},
	{Type: ProviderTypeMicrosoft, DisplayName: "Microsoft Entra ID", Fields: []IdentityProviderField{
		{Name: "client_id", Required: true}, {Name: "client_secret", Required: true, Secret: true}, {Name: "directory_id", Required: true},
	}},
}

// ListIdentityProviderKinds answers the types of provider Kagi federates, the ones ADR 31 keeps.
func ListIdentityProviderKinds() []IdentityProviderKind {
	out := make([]IdentityProviderKind, len(identityProviderKinds))
	for i, k := range identityProviderKinds {
		out[i] = IdentityProviderKind{Type: k.Type, DisplayName: k.DisplayName, Fields: append([]IdentityProviderField{}, k.Fields...)}
	}
	return out
}

func findIdentityProviderKind(t IdentityProviderType) (IdentityProviderKind, bool) {
	for _, k := range identityProviderKinds {
		if k.Type == t {
			return k, true
		}
	}
	return IdentityProviderKind{}, false
}

// CheckFields refuses a provider without a required field of its type, or with a field its type does not take. A
// replace may leave the secret out to keep the stored one.
func (p IdentityProvider) CheckFields(secretRequired bool) error {
	kind, ok := findIdentityProviderKind(p.Type)
	if !ok {
		return errs.New(errs.ValidationFailed, "the request has invalid fields").
			WithFields(errs.FieldError{Field: "type", Code: errs.InvalidField.Code, Message: "type must be oidc, google or microsoft"})
	}
	values := map[string]string{"issuer": p.Issuer, "client_id": p.ClientID, "client_secret": p.ClientSecret, "directory_id": p.DirectoryID}
	taken := map[string]bool{}
	var problems []errs.FieldError
	for _, f := range kind.Fields {
		taken[f.Name] = true
		if f.Required && values[f.Name] == "" && (!f.Secret || secretRequired) {
			problems = append(problems, errs.FieldError{Field: f.Name, Code: errs.InvalidField.Code, Message: f.Name + " is required"})
		}
	}
	for _, name := range []string{"issuer", "directory_id"} {
		if !taken[name] && values[name] != "" {
			problems = append(problems, errs.FieldError{Field: name, Code: errs.InvalidField.Code, Message: name + " is not a field of a " + string(p.Type) + " provider"})
		}
	}
	if taken["directory_id"] && p.DirectoryID != "" {
		if _, err := ids.Parse(p.DirectoryID); err != nil {
			problems = append(problems, errs.FieldError{Field: "directory_id", Code: errs.InvalidField.Code, Message: "directory_id must be the ID of the directory, a UUID"})
		}
	}
	if len(problems) > 0 {
		return errs.New(errs.ValidationFailed, "the request has invalid fields").WithFields(problems...)
	}
	return nil
}

// ProviderKey is the provider's name in the identity provider, unique across tenants.
func (p IdentityProvider) ProviderKey() string { return BuildProviderKey(p.TenantID, p.Name) }

func BuildProviderKey(tenantID ids.UUID, name string) string {
	return tenantID.String() + "-idp-" + name
}

func ReadProviderName(tenantID ids.UUID, key string) (string, bool) {
	return strings.CutPrefix(key, tenantID.String()+"-idp-")
}
