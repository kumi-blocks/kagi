package bootstrap

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
)

var offReset = PasswordResetConfig{Email: "off", TTL: 30 * time.Minute, EmailRequests: 3, EmailWindow: time.Hour, SMTP: ResetSMTPConfig{Port: 587, TLS: "starttls"}}

func TestPasswordResetConfigNeedsTheSourceOfItsEmail(t *testing.T) {
	envReset := offReset
	envReset.Email, envReset.ConsoleURL = "env", "https://console.kumi.test"
	envReset.SMTP.Host, envReset.SMTP.FromAddress = "smtp.kumi.test", "no-reply@kumi.test"
	platform := offReset
	platform.Email, platform.ConsoleURL = "platform", "https://console.kumi.test"
	for name, reset := range map[string]PasswordResetConfig{"off": offReset, "env": envReset, "platform": platform} {
		if err := reset.validate("https://idp.kumi.test"); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	devConsole := platform
	devConsole.ConsoleURL = "http://localhost:5173"
	if err := devConsole.validate("http://localhost:8000"); err != nil {
		t.Errorf("an http console with an http issuer refused: %v", err)
	}

	for want, change := range map[string]func(*PasswordResetConfig){
		"KAGI_PASSWORD_RESET_EMAIL must":     func(c *PasswordResetConfig) { c.Email = "tenant" },
		"KAGI_CONSOLE_URL must be an":        func(c *PasswordResetConfig) { c.ConsoleURL = "" },
		"KAGI_CONSOLE_URL must be https":     func(c *PasswordResetConfig) { c.ConsoleURL = "http://console.kumi.test" },
		"KAGI_PASSWORD_RESET_SMTP_HOST":      func(c *PasswordResetConfig) { c.SMTP.Host = "" },
		"KAGI_PASSWORD_RESET_FROM_ADDRESS":   func(c *PasswordResetConfig) { c.SMTP.FromAddress = "" },
		"KAGI_PASSWORD_RESET_SMTP_TLS":       func(c *PasswordResetConfig) { c.SMTP.TLS = "none" },
		"KAGI_PASSWORD_RESET_TTL":            func(c *PasswordResetConfig) { c.TTL = time.Minute },
		"KAGI_PASSWORD_RESET_EMAIL_REQUESTS": func(c *PasswordResetConfig) { c.EmailRequests = 0 },
	} {
		reset := envReset
		change(&reset)
		if err := reset.validate("https://idp.kumi.test"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", want, err)
		}
	}
	if err := platform.validate("https://idp.kumi.test"); err != nil {
		t.Fatalf("platform needs no SMTP of its own: %v", err)
	}
}

func TestConfigNeedsThePlatformTenantAndTheSchema(t *testing.T) {
	valid := Config{
		Installation:     auth.InstallationSaaS,
		PlatformTenantID: "01990000-0000-7000-8000-0000000000ff", Schema: "kumi",
		KafkaBrokers: []string{"localhost:9092"}, Issuer: "https://idp.kumi.test", APIDocs: "protected",
		RetireAfter: 10 * time.Minute, TemporaryPasswordTTL: 72 * time.Hour, InvitationTTL: 72 * time.Hour, SecondOperator: SecondOperatorRequired, Environment: "production",
		BootstrapAdmin: BootstrapAdmin{Username: "ana", Email: "ana@kumi.test", Password: "first"},
		SignIn: SignInConfig{
			FlowTTL: 5 * time.Minute, CodeTTL: time.Minute, AssertionMaxAge: time.Minute, IPWindow: 5 * time.Minute,
			EmailWindow: 15 * time.Minute, DiscoverWindow: time.Minute, PurgeEvery: time.Minute, FlowMFAAttempts: 5,
		},
		PasswordReset: offReset,
	}
	valid.Database.URL = "postgres://localhost/kagi"
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	withBucket := valid
	withBucket.BrandingBucket = "kagi-branding"
	if err := withBucket.Validate(); err != nil {
		t.Fatalf("a branding bucket refused: %v", err)
	}
	withServices := valid
	withServices.Services = map[string]string{"kanri": "https://kanri.kumi.test/.well-known/jwks.json"}
	if err := withServices.Validate(); err != nil {
		t.Fatalf("the keys of the Kanri refused: %v", err)
	}
	platformSender := offReset
	platformSender.Email, platformSender.ConsoleURL = "platform", "https://console.kumi.test"
	onePerson := valid
	onePerson.SecondOperator, onePerson.Environment = SecondOperatorOff, "dev"
	if err := onePerson.Validate(); err != nil {
		t.Fatalf("a dev installation of one person refused: %v", err)
	}
	byoc := valid
	byoc.Installation, byoc.PasswordReset = auth.InstallationBYOC, platformSender
	if err := byoc.Validate(); err != nil {
		t.Fatalf("the email provider of a BYOC customer refused: %v", err)
	}
	for name, change := range map[string]func(*Config){
		"the sender of the SaaS comes only from the environment":     func(c *Config) { c.Installation, c.PasswordReset = auth.InstallationSaaS, platformSender },
		"KUMI_INSTALLATION is required":                              func(c *Config) { c.Installation = "" },
		"KAGI_INVITATION_TTL":                                        func(c *Config) { c.InvitationTTL = 8 * 24 * time.Hour },
		`KAGI_SERVICES has "billing"`:                                func(c *Config) { c.Services = map[string]string{"billing": "https://billing.kumi.test/jwks"} },
		"the address of kanri in KAGI_SERVICES must be":              func(c *Config) { c.Services = map[string]string{"kanri": "http://kanri.kumi.test/jwks"} },
		`needs DEPLOYMENT_ENV set to local or dev, not "production"`: func(c *Config) { c.SecondOperator = SecondOperatorOff },
		"KAGI_SECOND_OPERATOR must be":                               func(c *Config) { c.SecondOperator = "no" },
		"the second operator must be another person": func(c *Config) {
			c.SecondBootstrapAdmin = SecondBootstrapAdmin{Username: "bruno", Email: "Ana@kumi.test", Password: "second"}
		},
		"TENANCY_TENANT_ID":    func(c *Config) { c.PlatformTenantID = "platform" },
		"DATABASE_SCHEMA":      func(c *Config) { c.Schema = "public" },
		"KAGI_BRANDING_BUCKET": func(c *Config) { c.BrandingBucket = "Kagi_Branding" },
	} {
		cfg := valid
		change(&cfg)
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestEnsureDatabaseTouchesNoDatabaseUnlessAsked(t *testing.T) {
	cfg := Config{MigrationDatabaseURL: "postgres://kagi_owner@127.0.0.1:1/kagi?connect_timeout=1"}
	if err := ensureDatabase(context.Background(), cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("without DATABASE_CREATE_IF_MISSING the start must not connect: %v", err)
	}
	cfg.CreateDatabase = true
	if err := ensureDatabase(context.Background(), cfg, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("with DATABASE_CREATE_IF_MISSING the start connects, and fails on a closed port")
	}
}
