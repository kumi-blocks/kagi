package bootstrap

import (
	"strings"
	"testing"
	"time"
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

func TestPasswordResetConfigMakesTheEngineProviderOfTheSMTPServer(t *testing.T) {
	reset := offReset
	reset.SMTP = ResetSMTPConfig{Host: "smtp.kumi.test", Port: 465, Username: "kagi", Password: "p", TLS: "tls", FromAddress: "no-reply@kumi.test", FromName: "Kumi"}
	got := reset.toEmailSettings()
	if got.Host != "smtp.kumi.test" || got.Port != 465 || got.Username != "kagi" || got.Password != "p" || got.TLS != "tls" ||
		got.FromAddress != "no-reply@kumi.test" || got.FromName != "Kumi" {
		t.Fatalf("settings = %+v", got)
	}
	if s := reset.toSettings(); s.TTL != 30*time.Minute || s.EmailRequests != 3 || s.EmailWindow != time.Hour {
		t.Fatalf("reset settings = %+v", s)
	}
}

func TestConfigNeedsThePlatformTenantAndTheSchema(t *testing.T) {
	valid := Config{
		PlatformTenantID: "01990000-0000-7000-8000-0000000000ff", Schema: "kumi",
		KafkaBrokers: []string{"localhost:9092"}, PlatformAdminSecret: "s", Issuer: "https://idp.kumi.test", APIDocs: "protected",
		RetireAfter: 10 * time.Minute, TemporaryPasswordTTL: 72 * time.Hour,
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
	for name, change := range map[string]func(*Config){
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
