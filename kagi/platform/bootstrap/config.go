package bootstrap

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/accessaudit"
	"github.com/kumi-blocks/libs/kumi-auth/go/revocation"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-store/go/postgres"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/httpapi"
	"github.com/kumi-blocks/kagi/kumi"
)

// Config is Kagi's part of the fork's configuration. Everything without a default is required: the fork does not
// start without it.
type Config struct {
	KafkaBrokers []string `env:"KAFKA_BROKERS"`
	Workers      []string `env:"KAGI_WORKERS" envDefault:"relay,rotation"`

	MinPasswordLength   int           `env:"KAGI_MIN_PASSWORD_LENGTH" envDefault:"12"`
	LockoutAttempts     int           `env:"KAGI_LOCKOUT_ATTEMPTS" envDefault:"5"`
	LockoutDuration     time.Duration `env:"KAGI_LOCKOUT_DURATION" envDefault:"15m"`
	ConsoleRedirectURIs []string      `env:"KAGI_CONSOLE_REDIRECT_URIS"`
	// ConsoleJWKSURI is where the console publishes the keys of its private_key_jwt (ADR 29 point C); empty keeps
	// the console's client secret.
	ConsoleJWKSURI      string `env:"KAGI_CONSOLE_JWKS_URI"`
	PlatformAdminSecret string `env:"KAGI_PLATFORM_ADMIN_SECRET"`
	// TemporaryPasswordTTL is how long a temporary password Kagi issues signs in before its first change (ADR 29).
	TemporaryPasswordTTL time.Duration `env:"KAGI_TEMPORARY_PASSWORD_TTL" envDefault:"72h"`

	// BootstrapAdmin is the first console admin of the platform tenant, created at the start when missing. The
	// identity provider has no administration of its own to create it from.
	BootstrapAdmin BootstrapAdmin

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

	// APIDocs serves the /v1 docs page and document: public, protected (any token of a usable tenant) or off.
	APIDocs string `env:"KAGI_API_DOCS" envDefault:"protected"`

	MigrationDatabaseURL string `env:"DATABASE_MIGRATION_URL"`
	AppRole              string `env:"DATABASE_APP_ROLE"`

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

func (b BootstrapAdmin) isSet() bool { return b.Username != "" || b.Email != "" || b.Password != "" }

const (
	maxLeeway               = 5 * time.Minute
	maxTemporaryPasswordTTL = 30 * 24 * time.Hour
)

func (c Config) Validate() error {
	var problems []error
	if c.Database.URL == "" {
		problems = append(problems, errors.New("DATABASE_URL is required"))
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
	if c.BootstrapAdmin.isSet() && (c.BootstrapAdmin.Username == "" || c.BootstrapAdmin.Password == "") {
		problems = append(problems, errors.New("KAGI_BOOTSTRAP_ADMIN_USERNAME and KAGI_BOOTSTRAP_ADMIN_PASSWORD go together"))
	}
	if !slices.Contains([]string{httpapi.DocsPublic, httpapi.DocsProtected, httpapi.DocsOff}, c.APIDocs) {
		problems = append(problems, errors.New("KAGI_API_DOCS must be public, protected or off"))
	}
	if err := c.checkConsoleJWKSURI(); err != nil {
		problems = append(problems, err)
	}
	if c.TemporaryPasswordTTL < time.Hour || c.TemporaryPasswordTTL > maxTemporaryPasswordTTL {
		problems = append(problems, errors.New("KAGI_TEMPORARY_PASSWORD_TTL must be between 1h and 720h"))
	}
	if c.Leeway < 0 || c.Leeway > maxLeeway {
		problems = append(problems, errors.New("AUTH_LEEWAY must be between 0 and 5m"))
	}
	if c.RetireAfter < kumi.MaxAccessTokenSeconds*time.Second+c.Leeway {
		problems = append(problems, errors.New("KAGI_KEYS_RETIRE_AFTER must cover the 5m access token and AUTH_LEEWAY"))
	}
	return errors.Join(problems...)
}

// checkConsoleJWKSURI asks for https, as the fork's dynamic registration does, except when the issuer itself is http
// (development).
func (c Config) checkConsoleJWKSURI() error {
	if c.ConsoleJWKSURI == "" {
		return nil
	}
	u, err := url.Parse(c.ConsoleJWKSURI)
	if err != nil || u.Host == "" {
		return fmt.Errorf("KAGI_CONSOLE_JWKS_URI must be an absolute URL: %q", c.ConsoleJWKSURI)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !strings.HasPrefix(c.Issuer, "http://")) {
		return errors.New("KAGI_CONSOLE_JWKS_URI must be https, or http when AUTH_ISSUER is http")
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

func (c Config) resolveMigrationURL() string {
	if c.MigrationDatabaseURL != "" {
		return c.MigrationDatabaseURL
	}
	return c.Database.URL
}

func (c Config) readRevocationBrokers() []string {
	if len(c.Revocation.Brokers) > 0 {
		return c.Revocation.Brokers
	}
	return c.KafkaBrokers
}

func (c Config) readRotationSettings(ring, idTokenRing string) command.RotationSettings {
	return command.RotationSettings{
		Ring: ring, CertName: c.SigningCert, ActivationDelay: c.ActivationDelay, Interval: c.RotationInterval,
		RetireAfter: c.RetireAfter, IdTokenRing: idTokenRing,
	}
}
