package bootstrap

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/accessaudit"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-auth/go/revocation"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-storage/go/storage"
	"github.com/kumi-blocks/libs/kumi-store/go/postgres"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/directory"
	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/httpapi"
	"github.com/kumi-blocks/kagi/kumi"
)

// Config is Kagi's part of the fork's configuration. Everything without a default is required: the fork does not
// start without it.
type Config struct {
	// Installation says what Kagi serves: the SaaS Kumi operates or the installation of one customer, which has none of
	// the routes on customers (ADR 42).
	Installation auth.Installation `env:"KUMI_INSTALLATION"`

	KafkaBrokers []string `env:"KAFKA_BROKERS"`
	Workers      []string `env:"KAGI_WORKERS" envDefault:"relay,rotation"`

	MinPasswordLength int `env:"KAGI_MIN_PASSWORD_LENGTH" envDefault:"12"`
	LockoutAttempts   int `env:"KAGI_LOCKOUT_ATTEMPTS" envDefault:"5"`
	// MaxProfiles is how many profiles of its own a tenant may have (ADR 32 point 4).
	MaxProfiles int `env:"KAGI_MAX_PROFILES" envDefault:"50"`
	// ProfileRecomputeEvery is how often the people of a profile whose change left them behind are recomputed.
	ProfileRecomputeEvery time.Duration `env:"KAGI_PROFILE_RECOMPUTE_EVERY" envDefault:"1m"`
	LockoutDuration       time.Duration `env:"KAGI_LOCKOUT_DURATION" envDefault:"15m"`
	ConsoleRedirectURIs   []string      `env:"KAGI_CONSOLE_REDIRECT_URIS"`
	// ConsoleJWKSURI is where the console publishes the keys of its private_key_jwt (ADR 29 point C); empty keeps
	// the console's client secret.
	ConsoleJWKSURI      string `env:"KAGI_CONSOLE_JWKS_URI"`
	PlatformAdminSecret string `env:"KAGI_PLATFORM_ADMIN_SECRET"`
	// Services are the services of Kumi that call Kagi with their own key, as name=address of the JWKS, separated by
	// commas (ADR 42 section 3). Their apps follow this list at every start. Without the Kanri there, the only caller of
	// PUT /v1/tenants/{tenant_id}, everybody is refused on that route.
	Services map[string]string `env:"KAGI_SERVICES" envKeyValSeparator:"="`
	// IdPPrivateHosts lets the issuer of an oidc provider be on a private network; off, Kagi reads discovery
	// documents from the Internet only.
	IdPPrivateHosts bool `env:"KAGI_IDP_PRIVATE_HOSTS" envDefault:"false"`
	// TemporaryPasswordTTL is how long a temporary password Kagi issues signs in before its first change (ADR 29).
	TemporaryPasswordTTL time.Duration `env:"KAGI_TEMPORARY_PASSWORD_TTL" envDefault:"72h"`
	// InvitationTTL is how long the link of an invitation to a customer tenant's first admin works (ADR 42 section 5).
	InvitationTTL time.Duration `env:"KAGI_INVITATION_TTL" envDefault:"72h"`
	// BrandingBucket holds the tenants' logos; STORAGE_* configure the provider (ADR 33). Empty turns the logo
	// upload off, and the console shows the tenant's name.
	BrandingBucket string `env:"KAGI_BRANDING_BUCKET"`
	// BrandingCheckEvery is how often Kagi reads the branding bucket to report it degraded.
	BrandingCheckEvery time.Duration `env:"KAGI_BRANDING_CHECK_EVERY" envDefault:"30s"`
	// PublicEmailDomains replace the built-in list of email domains no tenant may claim (ADR 34 point 6); empty keeps
	// it. Public suffixes are always refused.
	PublicEmailDomains []string `env:"KAGI_PUBLIC_EMAIL_DOMAINS"`
	// DNSServer, as host:port, is the only resolver asked for the domains' TXT records; empty uses the system's.
	DNSServer string `env:"KAGI_DNS_SERVER"`
	// DomainRecheckEvery is how often the worker looks for verified domains checked longer than DomainRecheckAfter ago.
	DomainRecheckEvery time.Duration `env:"KAGI_DOMAIN_RECHECK_EVERY" envDefault:"1h"`
	DomainRecheckAfter time.Duration `env:"KAGI_DOMAIN_RECHECK_AFTER" envDefault:"24h"`
	// TenantPurgeAfter is how long a closed tenant keeps its logo files; the worker looks every TenantPurgeEvery.
	TenantPurgeAfter time.Duration `env:"KAGI_TENANT_PURGE_AFTER" envDefault:"2160h"`
	TenantPurgeEvery time.Duration `env:"KAGI_TENANT_PURGE_EVERY" envDefault:"1h"`

	// SignIn are the times and limits of the console's sign-in through /v1/sign-in (ADR 30); the console's client
	// is verified by the keys at KAGI_CONSOLE_JWKS_URI, and without it /v1/sign-in answers 404.
	SignIn SignInConfig
	// PasswordReset is the console's "forgot password" (ADR 30 phase B).
	PasswordReset PasswordResetConfig

	// BootstrapAdmin is the first console admin of the platform tenant, created at the start when missing. The
	// identity provider has no administration of its own to create it from.
	BootstrapAdmin BootstrapAdmin
	// SecondBootstrapAdmin is the operator who confirms with the first one, created as they are.
	SecondBootstrapAdmin SecondBootstrapAdmin
	// SecondOperator says whether the invitation of a customer's first admin and the access of an operator need another
	// operator to confirm them (ADR 42 section 5). Off, whoever asks confirms, only where one person runs everything:
	// Environment local or dev.
	SecondOperator string `env:"KAGI_SECOND_OPERATOR" envDefault:"required"`
	Environment    string `env:"DEPLOYMENT_ENV" envDefault:"local"`

	// SigningCert is the identity provider's cert that signs every tenant's tokens with the key ring KEYS_SIGNING_RING.
	SigningCert string `env:"KAGI_KEYS_CERT" envDefault:"cert-kumi"`
	// ActivationDelay must exceed the JWKS cache of every product (AUTH_JWKS_REFRESH_EVERY, 10m by default).
	ActivationDelay  time.Duration `env:"KAGI_KEYS_ACTIVATION_DELAY" envDefault:"15m"`
	RotationInterval time.Duration `env:"KAGI_KEYS_ROTATION_INTERVAL"`
	RotationEvery    time.Duration `env:"KAGI_KEYS_RECONCILE_EVERY" envDefault:"1m"`
	// RetireAfter keeps the key that stopped signing in the JWKS: the access token TTL plus the largest product leeway.
	RetireAfter time.Duration `env:"KAGI_KEYS_RETIRE_AFTER" envDefault:"10m"`

	// Issuer is the iss of the tokens the fork issues, which Kagi's own API checks with the audience kagi.
	Issuer   string        `env:"AUTH_ISSUER"`
	Audience string        `env:"AUTH_AUDIENCE" envDefault:"kagi"`
	Leeway   time.Duration `env:"AUTH_LEEWAY" envDefault:"30s"`
	// DPoPOrigins are where /v1 is called: the public origin and the internal one Mado uses (ADR 16 D3).
	DPoPOrigins []string      `env:"AUTH_DPOP_ORIGINS"`
	DPoPWindow  time.Duration `env:"AUTH_DPOP_WINDOW" envDefault:"60s"`
	// TrustedProxies are the CIDRs or addresses past which X-Forwarded-For names the caller of /v1.
	TrustedProxies []string `env:"AUTH_TRUSTED_PROXIES"`

	// APIDocs serves the /v1 docs page and document: public, protected (any token of a usable tenant) or off.
	APIDocs string `env:"KAGI_API_DOCS" envDefault:"protected"`

	MigrationDatabaseURL string `env:"DATABASE_MIGRATION_URL"`
	AppRole              string `env:"DATABASE_APP_ROLE"`
	// CreateDatabase creates the database at the start when it is missing; only the per-developer local database
	// wants it, an environment provisions its databases.
	CreateDatabase bool `env:"DATABASE_CREATE_IF_MISSING"`

	// PlatformTenantID is the tenant of the installation's operators, provisioned at the start (ADR 21 section 5).
	PlatformTenantID string `env:"TENANCY_TENANT_ID"`
	// Schema is the base of Kagi's schema, which every tenant shares; RLS keeps them apart.
	Schema string `env:"DATABASE_SCHEMA"`

	Database   postgres.Config
	Revocation revocation.Config
	// AccessAudit picks the reads that go to the audit trail; AUDIT_ACCESS_READS is off by default (ADR 23).
	AccessAudit accessaudit.Config
}

type BootstrapAdmin struct {
	Username string `env:"KAGI_BOOTSTRAP_ADMIN_USERNAME"`
	Email    string `env:"KAGI_BOOTSTRAP_ADMIN_EMAIL"`
	Password string `env:"KAGI_BOOTSTRAP_ADMIN_PASSWORD"`
}

type SecondBootstrapAdmin struct {
	Username string `env:"KAGI_BOOTSTRAP_SECOND_OPERATOR_USERNAME"`
	Email    string `env:"KAGI_BOOTSTRAP_SECOND_OPERATOR_EMAIL"`
	Password string `env:"KAGI_BOOTSTRAP_SECOND_OPERATOR_PASSWORD"`
}

func (b SecondBootstrapAdmin) toAdmin() BootstrapAdmin { return BootstrapAdmin(b) }

const (
	SecondOperatorRequired = "required"
	SecondOperatorOff      = "off"
)

// singlePersonEnvironments are where one person may be both operators.
var singlePersonEnvironments = []string{"local", "dev"}

type SignInConfig struct {
	FlowTTL          time.Duration `env:"KAGI_SIGN_IN_FLOW_TTL" envDefault:"5m"`
	CodeTTL          time.Duration `env:"KAGI_SIGN_IN_CODE_TTL" envDefault:"60s"`
	AssertionMaxAge  time.Duration `env:"KAGI_SIGN_IN_ASSERTION_MAX_AGE" envDefault:"60s"`
	IPAttempts       int           `env:"KAGI_SIGN_IN_IP_ATTEMPTS" envDefault:"20"`
	IPWindow         time.Duration `env:"KAGI_SIGN_IN_IP_WINDOW" envDefault:"5m"`
	EmailFailures    int           `env:"KAGI_SIGN_IN_EMAIL_FAILURES" envDefault:"5"`
	EmailWindow      time.Duration `env:"KAGI_SIGN_IN_EMAIL_WINDOW" envDefault:"15m"`
	FlowMFAAttempts  int           `env:"KAGI_SIGN_IN_FLOW_MFA_ATTEMPTS" envDefault:"5"`
	DiscoverAttempts int           `env:"KAGI_SIGN_IN_DISCOVER_ATTEMPTS" envDefault:"30"`
	DiscoverWindow   time.Duration `env:"KAGI_SIGN_IN_DISCOVER_WINDOW" envDefault:"1m"`
	ClientRate       float64       `env:"KAGI_SIGN_IN_CLIENT_RATE" envDefault:"50"`
	PurgeEvery       time.Duration `env:"KAGI_SIGN_IN_PURGE_EVERY" envDefault:"1m"`
}

// PasswordResetConfig says where the reset links go out from and the console page they open. Email is off, env
// (the SaaS: Kumi's own SMTP server, from the KAGI_PASSWORD_RESET_SMTP_* below) or platform (BYOC: the email provider
// the platform tenant sets through PUT /v1/messaging/email); one source, never both.
type PasswordResetConfig struct {
	Email         string        `env:"KAGI_PASSWORD_RESET_EMAIL" envDefault:"off"`
	ConsoleURL    string        `env:"KAGI_CONSOLE_URL"`
	TTL           time.Duration `env:"KAGI_PASSWORD_RESET_TTL" envDefault:"30m"`
	EmailRequests int           `env:"KAGI_PASSWORD_RESET_EMAIL_REQUESTS" envDefault:"3"`
	EmailWindow   time.Duration `env:"KAGI_PASSWORD_RESET_EMAIL_WINDOW" envDefault:"1h"`
	SMTP          ResetSMTPConfig
}

type ResetSMTPConfig struct {
	Host        string `env:"KAGI_PASSWORD_RESET_SMTP_HOST"`
	Port        int    `env:"KAGI_PASSWORD_RESET_SMTP_PORT" envDefault:"587"`
	Username    string `env:"KAGI_PASSWORD_RESET_SMTP_USERNAME"`
	Password    string `env:"KAGI_PASSWORD_RESET_SMTP_PASSWORD"`
	TLS         string `env:"KAGI_PASSWORD_RESET_SMTP_TLS" envDefault:"starttls"`
	FromAddress string `env:"KAGI_PASSWORD_RESET_FROM_ADDRESS"`
	FromName    string `env:"KAGI_PASSWORD_RESET_FROM_NAME" envDefault:"Kumi"`
}

func (p PasswordResetConfig) toSettings() domain.PasswordResetSettings {
	return domain.PasswordResetSettings{TTL: p.TTL, EmailRequests: p.EmailRequests, EmailWindow: p.EmailWindow, ConsoleURL: p.ConsoleURL}
}

func (p PasswordResetConfig) toEmailSettings() domain.EmailSettings {
	s := p.SMTP
	return domain.EmailSettings{
		Host: s.Host, Port: s.Port, Username: s.Username, Password: s.Password, FromAddress: s.FromAddress, FromName: s.FromName, TLS: s.TLS,
	}
}

func (p PasswordResetConfig) validate(issuer string) error {
	if !slices.Contains([]string{directory.ResetEmailOff, directory.ResetEmailEnv, directory.ResetEmailPlatform}, p.Email) {
		return errors.New("KAGI_PASSWORD_RESET_EMAIL must be off, env or platform")
	}
	var problems []error
	if p.TTL < 5*time.Minute || p.TTL > 24*time.Hour {
		problems = append(problems, errors.New("KAGI_PASSWORD_RESET_TTL must be between 5m and 24h"))
	}
	if p.EmailRequests < 1 || p.EmailWindow <= 0 {
		problems = append(problems, errors.New("KAGI_PASSWORD_RESET_EMAIL_REQUESTS must be at least 1 and KAGI_PASSWORD_RESET_EMAIL_WINDOW positive"))
	}
	if p.Email == directory.ResetEmailOff {
		return errors.Join(problems...)
	}
	if err := checkHTTPSURL("KAGI_CONSOLE_URL", p.ConsoleURL, issuer); err != nil {
		problems = append(problems, err)
	}
	if p.Email == directory.ResetEmailEnv {
		if p.SMTP.Host == "" || p.SMTP.FromAddress == "" || p.SMTP.Port < 1 || p.SMTP.Port > 65535 {
			problems = append(problems, errors.New("KAGI_PASSWORD_RESET_SMTP_HOST, KAGI_PASSWORD_RESET_SMTP_PORT and KAGI_PASSWORD_RESET_FROM_ADDRESS are required with KAGI_PASSWORD_RESET_EMAIL=env"))
		}
		if p.SMTP.TLS != domain.TLSStartTLS && p.SMTP.TLS != domain.TLSImplicit {
			problems = append(problems, errors.New("KAGI_PASSWORD_RESET_SMTP_TLS must be starttls or tls"))
		}
	}
	return errors.Join(problems...)
}

func (s SignInConfig) toLimits() domain.SignInLimits {
	return domain.SignInLimits{
		FlowTTL: s.FlowTTL, CodeTTL: s.CodeTTL, IPAttempts: s.IPAttempts, IPWindow: s.IPWindow, EmailFailures: s.EmailFailures,
		EmailWindow: s.EmailWindow, FlowMFAAttempts: s.FlowMFAAttempts, DiscoverAttempts: s.DiscoverAttempts, DiscoverWindow: s.DiscoverWindow,
	}
}

func (s SignInConfig) validate() error {
	var problems []error
	if s.FlowTTL < time.Minute || s.FlowTTL > 15*time.Minute {
		problems = append(problems, errors.New("KAGI_SIGN_IN_FLOW_TTL must be between 1m and 15m"))
	}
	if s.CodeTTL < 10*time.Second || s.CodeTTL > 5*time.Minute {
		problems = append(problems, errors.New("KAGI_SIGN_IN_CODE_TTL must be between 10s and 5m"))
	}
	if s.AssertionMaxAge < 10*time.Second || s.AssertionMaxAge > 5*time.Minute {
		problems = append(problems, errors.New("KAGI_SIGN_IN_ASSERTION_MAX_AGE must be between 10s and 5m"))
	}
	if s.IPWindow <= 0 || s.EmailWindow <= 0 || s.DiscoverWindow <= 0 || s.PurgeEvery <= 0 {
		problems = append(problems, errors.New("the KAGI_SIGN_IN_*_WINDOW and KAGI_SIGN_IN_PURGE_EVERY must be positive"))
	}
	if s.FlowMFAAttempts < 1 {
		problems = append(problems, errors.New("KAGI_SIGN_IN_FLOW_MFA_ATTEMPTS must be at least 1"))
	}
	return errors.Join(problems...)
}

func (b BootstrapAdmin) isSet() bool { return b.Username != "" || b.Email != "" || b.Password != "" }

const (
	maxLeeway               = 5 * time.Minute
	maxTemporaryPasswordTTL = 30 * 24 * time.Hour
	maxInvitationTTL        = 7 * 24 * time.Hour
)

func (c Config) Validate() error {
	var problems []error
	if c.Database.URL == "" {
		problems = append(problems, errors.New("DATABASE_URL is required"))
	}
	if c.Installation == "" {
		problems = append(problems, errors.New("KUMI_INSTALLATION is required: saas or byoc"))
	}
	if _, err := c.readPlatformTenant(); err != nil {
		problems = append(problems, err)
	}
	if err := postgres.ValidateSchema(c.Schema); err != nil {
		problems = append(problems, fmt.Errorf("DATABASE_SCHEMA: %w", err))
	}
	if len(c.KafkaBrokers) == 0 {
		problems = append(problems, errors.New("KAFKA_BROKERS is required: Kagi publishes its events through the outbox"))
	}
	if c.PlatformAdminSecret == "" {
		problems = append(problems, errors.New("KAGI_PLATFORM_ADMIN_SECRET is required"))
	}
	if c.Issuer == "" {
		problems = append(problems, errors.New("AUTH_ISSUER is required"))
	}
	if err := c.checkServices(); err != nil {
		problems = append(problems, err)
	}
	if c.BootstrapAdmin.isSet() && (c.BootstrapAdmin.Username == "" || c.BootstrapAdmin.Password == "") {
		problems = append(problems, errors.New("KAGI_BOOTSTRAP_ADMIN_USERNAME and KAGI_BOOTSTRAP_ADMIN_PASSWORD go together"))
	}
	if err := c.checkOperators(); err != nil {
		problems = append(problems, err)
	}
	if !slices.Contains([]string{httpapi.DocsPublic, httpapi.DocsProtected, httpapi.DocsOff}, c.APIDocs) {
		problems = append(problems, errors.New("KAGI_API_DOCS must be public, protected or off"))
	}
	if err := c.checkConsoleJWKSURI(); err != nil {
		problems = append(problems, err)
	}
	if err := c.SignIn.validate(); err != nil {
		problems = append(problems, err)
	}
	if err := c.PasswordReset.validate(c.Issuer); err != nil {
		problems = append(problems, err)
	}
	if c.Installation == auth.InstallationSaaS && c.PasswordReset.Email == directory.ResetEmailPlatform {
		problems = append(problems, errors.New("KAGI_PASSWORD_RESET_EMAIL must be env or off with KUMI_INSTALLATION=saas: the sender of the SaaS comes only from the environment"))
	}
	if c.InvitationTTL < time.Hour || c.InvitationTTL > maxInvitationTTL {
		problems = append(problems, errors.New("KAGI_INVITATION_TTL must be between 1h and 168h"))
	}
	if c.TemporaryPasswordTTL < time.Hour || c.TemporaryPasswordTTL > maxTemporaryPasswordTTL {
		problems = append(problems, errors.New("KAGI_TEMPORARY_PASSWORD_TTL must be between 1h and 720h"))
	}
	if c.BrandingBucket != "" {
		if err := storage.ValidateBucketName(c.BrandingBucket); err != nil {
			problems = append(problems, fmt.Errorf("KAGI_BRANDING_BUCKET: %w", err))
		}
	}
	if c.Leeway < 0 || c.Leeway > maxLeeway {
		problems = append(problems, errors.New("AUTH_LEEWAY must be between 0 and 5m"))
	}
	if c.RetireAfter < kumi.MaxAccessTokenSeconds*time.Second+c.Leeway {
		problems = append(problems, errors.New("KAGI_KEYS_RETIRE_AFTER must cover the 5m access token and AUTH_LEEWAY"))
	}
	return errors.Join(problems...)
}

func (c Config) checkOperators() error {
	var problems []error
	switch {
	case c.SecondOperator != SecondOperatorRequired && c.SecondOperator != SecondOperatorOff:
		problems = append(problems, errors.New("KAGI_SECOND_OPERATOR must be required or off"))
	case c.SecondOperator == SecondOperatorOff && !slices.Contains(singlePersonEnvironments, c.Environment):
		problems = append(problems, fmt.Errorf("KAGI_SECOND_OPERATOR=off is only for DEPLOYMENT_ENV local or dev, not %q", c.Environment))
	}
	first, second := c.BootstrapAdmin, c.SecondBootstrapAdmin
	if !second.toAdmin().isSet() {
		return errors.Join(problems...)
	}
	if second.Username == "" || second.Email == "" || second.Password == "" {
		problems = append(problems, errors.New("KAGI_BOOTSTRAP_SECOND_OPERATOR_USERNAME, KAGI_BOOTSTRAP_SECOND_OPERATOR_EMAIL and KAGI_BOOTSTRAP_SECOND_OPERATOR_PASSWORD go together"))
	}
	if second.Username == first.Username || domain.NormalizeEmail(second.Email) == domain.NormalizeEmail(first.Email) || second.Password == first.Password {
		problems = append(problems, errors.New("the second operator must be another person: KAGI_BOOTSTRAP_SECOND_OPERATOR_* and KAGI_BOOTSTRAP_ADMIN_* cannot repeat the username, the email or the password"))
	}
	return errors.Join(problems...)
}

func (c Config) checkServices() error {
	var problems []error
	for _, name := range slices.Sorted(maps.Keys(c.Services)) {
		if !domain.IsKnownService(name) {
			problems = append(problems, fmt.Errorf("KAGI_SERVICES has %q, which is not a service of Kumi", name))
			continue
		}
		if err := checkJWKSURI("the address of "+name+" in KAGI_SERVICES", c.Services[name], c.Issuer); err != nil {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

func (c Config) checkConsoleJWKSURI() error {
	if c.ConsoleJWKSURI == "" {
		return nil
	}
	return checkJWKSURI("KAGI_CONSOLE_JWKS_URI", c.ConsoleJWKSURI, c.Issuer)
}

// checkJWKSURI is checkHTTPSURL for the keys of a service, which also takes http to a Kubernetes service name: that call
// never leaves the cluster, as when every product reads the keys of Kagi.
func checkJWKSURI(name, raw, issuer string) error {
	if u, err := url.Parse(raw); err == nil && u.Scheme == "http" && isClusterService(u.Hostname()) {
		return nil
	}
	if err := checkHTTPSURL(name, raw, issuer); err != nil {
		return fmt.Errorf("%w; http also goes to a service inside the cluster, <service>.<namespace>.svc or .svc.cluster.local", err)
	}
	return nil
}

func isClusterService(host string) bool {
	labels := strings.Split(strings.TrimSuffix(host, ".cluster.local"), ".")
	return len(labels) == 3 && labels[0] != "" && labels[1] != "" && labels[2] == "svc"
}

// checkHTTPSURL asks for an absolute https URL, or http when the issuer itself is http (development).
func checkHTTPSURL(name, raw, issuer string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s must be an absolute URL: %q", name, raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !strings.HasPrefix(issuer, "http://")) {
		return fmt.Errorf("%s must be https, or http when AUTH_ISSUER is http", name)
	}
	return nil
}

func (c Config) readPlatformTenant() (ids.UUID, error) {
	id, err := ids.Parse(c.PlatformTenantID)
	if err != nil {
		return ids.Nil, fmt.Errorf("TENANCY_TENANT_ID must be the UUID of the platform tenant: %q", c.PlatformTenantID)
	}
	return id, nil
}

// readProviderRedirectURI is the console's callback, under the origin of its redirect URI, where every identity
// provider sends the browser back to the BFF (ADR 34 point 1); empty without a console.
func (c Config) readProviderRedirectURI() string {
	if len(c.ConsoleRedirectURIs) == 0 {
		return ""
	}
	u, err := url.Parse(c.ConsoleRedirectURIs[0])
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + domain.SSOCallbackPath
}

// readIssuerHost is the host the identity provider reads the iss of a sign-in's tokens from.
func (c Config) readIssuerHost() string {
	u, err := url.Parse(c.Issuer)
	if err != nil {
		return ""
	}
	return u.Host
}

func (c Config) resolveMigrationURL() string {
	if c.MigrationDatabaseURL != "" {
		return c.MigrationDatabaseURL
	}
	return c.Database.URL
}

func (c Config) readAuthConfig() auth.Config {
	return auth.Config{
		Issuer: c.Issuer, Audience: c.Audience, Leeway: c.Leeway,
		DPoPOrigins: c.DPoPOrigins, DPoPWindow: c.DPoPWindow, TrustedProxies: c.TrustedProxies,
	}
}

func (c Config) readRotationSettings(ring, idTokenRing string) command.RotationSettings {
	return command.RotationSettings{
		Ring: ring, CertName: c.SigningCert, ActivationDelay: c.ActivationDelay, Interval: c.RotationInterval,
		RetireAfter: c.RetireAfter, IdTokenRing: idTokenRing,
	}
}
