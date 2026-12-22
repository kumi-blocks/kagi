// Package bootstrap starts Kagi inside the fork: its API, its workers and its database, next to the identity
// provider it administers in the same process.
package bootstrap

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/accessaudit"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-auth/go/revocation"
	"github.com/kumi-blocks/libs/kumi-auth/go/rotation"
	"github.com/kumi-blocks/libs/kumi-core/go/clock"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/relay"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys"
	"github.com/kumi-blocks/libs/kumi-runtime/go/app"
	"github.com/kumi-blocks/libs/kumi-runtime/go/config"
	"github.com/kumi-blocks/libs/kumi-store/go/postgres"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/catalog"
	"github.com/kumi-blocks/kagi/kagi/identity/adapters/directory"
	"github.com/kumi-blocks/kagi/kagi/identity/adapters/dns"
	"github.com/kumi-blocks/kagi/kagi/identity/adapters/objectstore"
	identitypostgres "github.com/kumi-blocks/kagi/kagi/identity/adapters/postgres"
	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/httpapi"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
	"github.com/kumi-blocks/kagi/kagi/migrations"
	"github.com/kumi-blocks/kagi/kagi/platform/migrate"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/object"
)

const (
	serviceName          = "kagi"
	eventSource          = "/kagi"
	relayInterval        = time.Second
	startupRetryInterval = 30 * time.Second

	workerRelay    = "relay"
	workerRotation = "rotation"
)

// Service is what the identity provider's server mounts: Kagi has no HTTP listener of its own besides the admin one, so
// /v1 and the protocol share one origin.
type Service struct {
	// API is the handler of /v1, nil when RUN_MODE runs no API.
	API http.Handler
	// InstrumentHTTP goes around the whole server: the span of each request, which continues the caller's trace, and the
	// HTTP metrics.
	InstrumentHTTP func(http.Handler) http.Handler
}

// Start checks the configuration, migrates Kagi's schema and runs Kagi in the background. A missing or invalid
// setting fails before the identity provider serves anything; Kagi stopping, by a signal or a failure, stops the
// process.
func Start(ctx context.Context, version string) (*Service, error) {
	cfg, err := config.Load[Config]()
	if err != nil {
		return nil, err
	}
	if err = cfg.Validate(); err != nil {
		return nil, err
	}
	kumi.UseIdTokenActivationDelay(cfg.ActivationDelay)
	platform, err := cfg.readPlatformTenant()
	if err != nil {
		return nil, err
	}
	kumi.UsePlatformTenant(platform.String())
	a, err := app.New(ctx, app.Options{ServiceName: serviceName, Version: version})
	if err != nil {
		return nil, err
	}
	if err = migrateSchema(ctx, cfg, a.Logger()); err != nil {
		return nil, err
	}
	pool, err := postgres.NewPool(ctx, cfg.Database)
	if err != nil {
		return nil, err
	}
	a.AddReadinessCheck("postgres", postgres.NewReadinessCheck(pool))
	db := postgres.NewDB(pool, postgres.WithSchema(cfg.Schema, SchemaSuffix))
	deps, err := NewDeps(cfg, platform, identitypostgres.NewStore(db), directory.NewDirectory(cfg.SigningCert), a.Logger())
	if err != nil {
		pool.Close()
		return nil, err
	}
	kumi.UseScopeRule(newScopeRule(deps))
	deps.SignIn = directory.NewSignIn(cfg.readIssuerHost())
	deps.Mailer = directory.NewMailer(cfg.PasswordReset.Email, cfg.PasswordReset.toEmailSettings(), platform, a.Logger())
	if deps.Logos, err = openLogoStore(ctx, cfg, a.Logger()); err != nil {
		pool.Close()
		return nil, err
	}
	if store, ok := deps.Logos.(*objectstore.LogoStore); ok {
		health := newBrandingHealth(store.CheckBucket, cfg.BrandingCheckEvery, a.Logger())
		if a.RunMode().RunsAPI() {
			a.AddAPI(health)
		} else {
			a.AddWorker(health)
		}
	}
	var api http.Handler
	if a.RunMode().RunsAPI() {
		if api, err = addAPI(a, cfg, deps, db); err != nil {
			pool.Close()
			return nil, err
		}
	}
	closeWorkers := func() {}
	if a.RunMode().RunsWorker() {
		if closeWorkers, err = addWorkers(a, cfg, deps, db, platform); err != nil {
			pool.Close()
			return nil, err
		}
	}
	go func() {
		err := a.Run(ctx)
		closeWorkers()
		pool.Close()
		if err != nil {
			a.Logger().ErrorContext(ctx, "kagi stopped", "error", err)
			os.Exit(1)
		}
		os.Exit(0)
	}()
	return &Service{API: api, InstrumentHTTP: a.InstrumentHTTP}, nil
}

// openLogoStore opens KAGI_BRANDING_BUCKET and checks it before anything starts, so a wrong bucket fails the start
// and not the first upload. After the start brandingHealth watches it, without failing /readyz.
func openLogoStore(ctx context.Context, cfg Config, logger *slog.Logger) (domain.LogoStore, error) {
	if cfg.BrandingBucket == "" {
		logger.Warn("no branding bucket: the logo upload is off", "variable", "KAGI_BRANDING_BUCKET")
		return nil, nil
	}
	client, err := objectstore.OpenClient(ctx, os.LookupEnv)
	if err != nil {
		return nil, err
	}
	bucket, err := client.OpenBucket(ctx, cfg.BrandingBucket)
	if err != nil {
		return nil, err
	}
	store, err := objectstore.NewLogoStore(bucket)
	if err != nil {
		return nil, err
	}
	return store, store.CheckBucket(ctx)
}

func migrateSchema(ctx context.Context, cfg Config, logger *slog.Logger) error {
	if err := ensureDatabase(ctx, cfg, logger); err != nil {
		return err
	}
	migrator, err := migrate.New(logger, migrate.Options{
		DatabaseURL: cfg.resolveMigrationURL(), AppRole: cfg.AppRole, Source: migrations.FS, BaseSchemas: []string{cfg.Schema},
	})
	if err != nil {
		return err
	}
	return migrator.Up(ctx)
}

func ensureDatabase(ctx context.Context, cfg Config, logger *slog.Logger) error {
	if !cfg.CreateDatabase {
		return nil
	}
	created, err := migrate.EnsureDatabase(ctx, cfg.resolveMigrationURL())
	if created {
		logger.InfoContext(ctx, "database created")
	}
	return err
}

// NewDeps builds the ports of the use cases; the tests build them with fakes.
func NewDeps(cfg Config, platform ids.UUID, store *identitypostgres.Store, admin domain.Directory, logger *slog.Logger) (command.Deps, error) {
	scopes, err := catalog.Load()
	if err != nil {
		return command.Deps{}, err
	}
	services := cfg.readServices()
	if err = auth.CheckServices(cfg.Installation, slices.Sorted(maps.Keys(services)), scopes.ListRules()); err != nil {
		return command.Deps{}, err
	}
	scopes = scopes.ForInstallation(cfg.Installation)
	return command.Deps{
		UoW: store, Tenants: store, Audit: store, Events: store, InitialCredentials: store, Invitations: store, Directory: admin, SignIns: store, Catalog: scopes,
		Domains: store, DNS: dns.NewResolver(cfg.DNSServer), FederatedIdentities: store, SSO: directory.NewSSO(cfg.readProviderRedirectURI(), cfg.IdPPrivateHosts),
		Discovery: directory.NewIssuerDiscovery(cfg.IdPPrivateHosts),
		IDs:       ids.NewGenerator(clock.System()), Clock: clock.System(), Logger: logger,
		Settings: command.Settings{
			PlatformTenantID:     platform,
			MinPasswordLength:    cfg.MinPasswordLength,
			MaxProfiles:          cfg.MaxProfiles,
			Lockout:              domain.Lockout{MaxFailedSignins: cfg.LockoutAttempts, Duration: cfg.LockoutDuration},
			ConsoleRedirectURIs:  cfg.ConsoleRedirectURIs,
			ConsoleJWKSURI:       cfg.ConsoleJWKSURI,
			PlatformAdminSecret:  cfg.PlatformAdminSecret,
			Services:             services,
			TemporaryPasswordTTL: cfg.TemporaryPasswordTTL,
			SignIn:               cfg.SignIn.toLimits(),
			PasswordReset:        cfg.PasswordReset.toSettings(),
			Invitation:           domain.InvitationSettings{TTL: cfg.InvitationTTL, ConsoleURL: cfg.PasswordReset.ConsoleURL},
			ProviderRedirectURI:  cfg.readProviderRedirectURI(),
			PublicEmailDomains:   cfg.PublicEmailDomains,
			DomainRecheckAfter:   cfg.DomainRecheckAfter,
			TenantPurgeAfter:     cfg.TenantPurgeAfter,
		},
	}, nil
}

// newScopeRule tells the signing of each token whether its caller may still have the scope (ADR 42 rule 7).
func newScopeRule(deps command.Deps) kumi.ScopeRule {
	return func(scope string, caller auth.Caller, tenantID string) bool {
		id, err := ids.Parse(tenantID)
		return err == nil && deps.Catalog.IsHeldBy(scope, domain.Holder{Caller: caller, Platform: deps.Settings.IsPlatform(id)})
	}
}

// NewUseCases is what /v1 calls; keys is nil where the key port is not open, as in the tests of the other routes.
func NewUseCases(deps command.Deps, keys *command.SigningKeys) httpapi.UseCases {
	return httpapi.UseCases{
		CreateUser:              command.NewCreateUser(deps),
		UpdateUserAccess:        command.NewUpdateUserAccess(deps),
		UnlockUser:              command.NewUnlockUser(deps),
		DisableUser:             command.NewDisableUser(deps),
		EnableUser:              command.NewEnableUser(deps),
		CreateProfile:           command.NewCreateProfile(deps),
		ReplaceProfile:          command.NewReplaceProfile(deps),
		DeleteProfile:           command.NewDeleteProfile(deps),
		UpdateMFAPolicy:         command.NewUpdateMFAPolicy(deps),
		ReplaceIPAllowlist:      command.NewReplaceIPAllowlist(deps),
		UpdateSystemSettings:    command.NewUpdateSystemSettings(deps),
		ResetUserMFA:            command.NewResetUserMFA(deps),
		CreateApp:               command.NewCreateApp(deps),
		ReplaceAppScopes:        command.NewReplaceAppScopes(deps),
		DeleteApp:               command.NewDeleteApp(deps),
		InviteFirstAdmin:        command.NewInviteFirstAdmin(deps),
		ResendInvitation:        command.NewResendInvitation(deps),
		CancelInvitation:        command.NewCancelInvitation(deps),
		AcceptInvitation:        command.NewAcceptInvitation(deps),
		DiscoverSignIn:          command.NewDiscoverSignIn(deps),
		SignInWithPassword:      command.NewSignInWithPassword(deps),
		ChangeSignInPassword:    command.NewChangeSignInPassword(deps),
		StartMfaSetup:           command.NewStartMfaSetup(deps),
		ConfirmMfaSetup:         command.NewConfirmMfaSetup(deps),
		VerifySignInMfa:         command.NewVerifySignInMfa(deps),
		StartSsoSignIn:          command.NewStartSsoSignIn(deps),
		FinishSsoSignIn:         command.NewFinishSsoSignIn(deps),
		UnlinkFederatedIdentity: command.NewUnlinkFederatedIdentity(deps),
		UpdateSignInPolicy:      command.NewUpdateSignInPolicy(deps),
		UpdateUserBreakGlass:    command.NewUpdateUserBreakGlass(deps),
		RequestPasswordReset:    command.NewRequestPasswordReset(deps),
		ConfirmPasswordReset:    command.NewConfirmPasswordReset(deps),
		ApplyTenantState:        command.NewApplyTenantState(deps),
		CreateIdentityProvider:  command.NewCreateIdentityProvider(deps),
		ReplaceIdentityProvider: command.NewReplaceIdentityProvider(deps),
		DeleteIdentityProvider:  command.NewDeleteIdentityProvider(deps),
		SaveMessagingProvider:   command.NewSaveMessagingProvider(deps),
		DeleteMessagingProvider: command.NewDeleteMessagingProvider(deps),
		TestMessagingProvider:   command.NewTestMessagingProvider(deps),
		UpdatePasswordRecovery:  command.NewUpdatePasswordRecovery(deps),
		UpdateBranding:          command.NewUpdateBranding(deps),
		ReplaceLogo:             command.NewReplaceLogo(deps),
		DeleteLogo:              command.NewDeleteLogo(deps),
		UpdatePasswordPolicy:    command.NewUpdatePasswordPolicy(deps),
		ClaimIdentityDomain:     command.NewClaimIdentityDomain(deps),
		VerifyIdentityDomain:    command.NewVerifyIdentityDomain(deps),
		DeleteIdentityDomain:    command.NewDeleteIdentityDomain(deps),
		ReleaseTenantDomain:     command.NewReleaseTenantDomain(deps),
		SigningKeys:             keys,
		Queries:                 query.New(deps.Directory, deps.FederatedIdentities, deps.Audit, deps.Settings.Lockout, deps.Clock),
		Logos:                   query.NewLogos(deps.Directory, deps.Logos),
		Domains:                 query.NewDomains(deps.Domains),
		FederatedIdentities:     query.NewFederatedIdentities(deps.Directory, deps.FederatedIdentities),
		Invitations:             query.NewInvitations(deps.Tenants, deps.Invitations, deps.Settings.IsPlatform, deps.Clock),
		Catalog:                 deps.Catalog,
		IsPlatform:              deps.Settings.IsPlatform,
		ProviderRedirectURI:     deps.Settings.ProviderRedirectURI,
	}
}

// NewTenantResolver is the request tenant resolver of the API.
func NewTenantResolver(deps command.Deps) tenancy.Resolver {
	return registryResolver{settings: deps.Settings, tenants: deps.Tenants}
}

// addAPI verifies Kagi's own tokens with kumi-auth, reading the access token keys from the identity provider in
// the same process, and follows the revocations and the key rotations like every other product.
func addAPI(a *app.App, cfg Config, deps command.Deps, db *postgres.DB) (http.Handler, error) {
	if _, ok := deps.Settings.Services[domain.ServiceKanri]; !ok {
		a.Logger().Info("no Kanri: nobody applies the state of tenants", "variables", "KAGI_SERVICES, KAGI_KANRI_SECRET")
	}
	keySet := newProcessKeySet(object.GetKumiAccessTokenJsonWebKeySet, clock.System())
	brokers := cfg.readRevocationBrokers()
	registry := revocation.NewRegistry(cfg.Revocation.Lookback)
	revocations, err := revocation.NewWatcher(revocation.WatcherConfig{
		Brokers: brokers, Topic: cfg.Revocation.Topic, Lookback: cfg.Revocation.Lookback, Logger: a.Logger(),
	}, registry)
	if err != nil {
		return nil, err
	}
	rotations, err := rotation.NewWatcher(rotation.WatcherConfig{Brokers: brokers, Logger: a.Logger()}, keySet)
	if err != nil {
		return nil, err
	}
	a.AddAPI(revocations, rotations)
	verifier, err := auth.NewVerifier(keySet, cfg.Issuer, cfg.Audience, cfg.Leeway, auth.WithRevocations(registry))
	if err != nil {
		return nil, err
	}
	signer, settings, err := readKeyPort(cfg)
	if err != nil {
		return nil, err
	}
	keys := command.NewSigningKeys(deps, signer, identitypostgres.NewStore(db), settings)
	recorder, err := addAccessAudit(a, cfg)
	if err != nil {
		return nil, err
	}
	var consoleClients domain.ConsoleClientVerifier
	if cfg.ConsoleJWKSURI != "" {
		consoleClients = directory.NewConsoleClients(cfg.ConsoleJWKSURI, cfg.Issuer, cfg.SignIn.AssertionMaxAge)
	}
	return httpapi.NewRouter(httpapi.RouterConfig{
		Installation: cfg.Installation,
		Verifier:     verifier, Resolver: NewTenantResolver(deps), Logger: a.Logger(), DocsMode: cfg.APIDocs,
		UseCases: NewUseCases(deps, keys), AccessRecorder: recorder, ConsoleClients: consoleClients, SignInRate: cfg.SignIn.ClientRate,
	})
}

// addAccessAudit builds the recorder of the accesses to /v1; with AUDIT_ACCESS_READS=kiroku the tenant read policy
// comes from Kiroku's settings topic, and the API is ready only once it has read them.
func addAccessAudit(a *app.App, cfg Config) (*accessaudit.Recorder, error) {
	source, watcher, err := accessaudit.NewSource(cfg.AccessAudit, cfg.KafkaBrokers, a.Logger())
	if err != nil {
		return nil, err
	}
	if watcher != nil {
		a.AddAPI(watcher)
		a.AddReadinessCheck("access-audit-settings", watcher.Ready)
	}
	return accessaudit.NewRecorder(accessaudit.RecorderConfig{Product: serviceName, Source: source, Logger: a.Logger()})
}

func addWorkers(a *app.App, cfg Config, deps command.Deps, db *postgres.DB, platform ids.UUID) (func(), error) {
	for _, w := range cfg.Workers {
		if !slices.Contains([]string{workerRelay, workerRotation}, w) {
			return nil, fmt.Errorf("KAGI_WORKERS: unknown worker %q", w)
		}
	}
	if len(cfg.KafkaBrokers) == 0 {
		return nil, errors.New("KAFKA_BROKERS is required to run the kagi workers")
	}
	a.AddWorker(newStartupTask("platform-tenant", a.Logger(), func(ctx context.Context) error {
		// before the reconciliation, which reads the profiles and the scopes from the columns
		users, apps, err := directory.BackfillAccessColumns(ctx)
		if err != nil {
			return err
		}
		a.Logger().InfoContext(ctx, "access columns backfilled", "users", users, "applications", apps)
		if err := command.NewProvisionTenant(deps).Execute(ctx, platform); err != nil {
			return err
		}
		// before the reconciliation, which computes what each person holds from the stored grants
		grants, err := command.NewMigrateGrants(deps).Execute(ctx)
		a.Logger().InfoContext(ctx, "stored grants follow the catalog", "grants_updated", grants)
		if err != nil {
			return err
		}
		services, err := command.NewReconcileServices(deps).Execute(ctx)
		a.Logger().InfoContext(ctx, "services reconciled", "services_updated", services)
		if err != nil {
			return err
		}
		updated, err := command.NewReconcileProfiles(deps).Execute(ctx)
		a.Logger().InfoContext(ctx, "profiles reconciled", "users_updated", updated)
		if err != nil {
			return err
		}
		consoles, err := command.NewReconcileConsoleApps(deps).Execute(ctx)
		a.Logger().InfoContext(ctx, "console apps reconciled", "consoles_updated", consoles)
		if err != nil || !cfg.BootstrapAdmin.isSet() {
			return err
		}
		admin := cfg.BootstrapAdmin
		created, err := command.NewBootstrapAdmin(deps).Execute(ctx, command.BootstrapAdminInput{Username: admin.Username, Email: admin.Email, Password: admin.Password})
		if created {
			a.Logger().InfoContext(ctx, "bootstrap admin created", "username", admin.Username)
		}
		return err
	}))
	a.AddWorker(newStartupTask("sign-in-emails", a.Logger(), func(ctx context.Context) error {
		return backfillSignInEmails(ctx, a.Logger())
	}))
	a.AddWorker(newStartupTask("onboarding-passwords", a.Logger(), func(ctx context.Context) error {
		retired, err := command.NewRetireOnboardingPasswords(deps).Execute(ctx)
		a.Logger().InfoContext(ctx, "temporary passwords of the platform retired", "people", retired)
		return err
	}))
	a.AddWorker(app.NewPollingLoop("profile-recompute", cfg.ProfileRecomputeEvery, a.Logger(), command.NewRecomputePendingProfiles(deps).Execute))
	a.AddWorker(app.NewPollingLoop("sign-in-purge", cfg.SignIn.PurgeEvery, a.Logger(), command.NewPurgeSignIns(deps).Execute))
	a.AddWorker(app.NewPollingLoop("domain-recheck", cfg.DomainRecheckEvery, a.Logger(), command.NewRecheckIdentityDomains(deps).Execute))
	a.AddWorker(app.NewPollingLoop("tenant-purge", cfg.TenantPurgeEvery, a.Logger(), command.NewPurgeClosedTenants(deps).Execute))
	closeRelay := func() {}
	if slices.Contains(cfg.Workers, workerRelay) {
		producer, err := relay.NewProducer(cfg.KafkaBrokers)
		if err != nil {
			return nil, fmt.Errorf("create kafka producer: %w", err)
		}
		r, err := relay.New(relay.NewPostgresSource(db, tenancy.Tenant{ID: platform}), producer, relay.Config{Source: eventSource, Logger: a.Logger()})
		if err != nil {
			producer.Close()
			return nil, err
		}
		a.AddWorker(app.NewPollingLoop("outbox-relay", relayInterval, a.Logger(), r.RelayPending))
		closeRelay = producer.Close
	}
	if slices.Contains(cfg.Workers, workerRotation) {
		if err := addRotation(a, cfg, deps, db); err != nil {
			closeRelay()
			return nil, err
		}
	}
	return closeRelay, nil
}

// backfillSignInEmails gives the people from before the unique sign-in email theirs (ADR 30 point 2, ADR 31). While
// emails repeat, the people with them do not sign in to the console and the log names them by hash.
func backfillSignInEmails(ctx context.Context, logger *slog.Logger) error {
	repeated, filled, err := directory.BackfillSignInEmails(ctx)
	if err != nil {
		return err
	}
	for _, r := range repeated {
		logger.WarnContext(ctx, "email repeated among the tenants' people: they cannot sign in to the console until an admin fixes it",
			"email_hash", hex.EncodeToString(domain.HashSignInKey(r.Email)), "people", r.Count)
	}
	logger.InfoContext(ctx, "sign-in emails backfilled", "people", filled, "kagi_duplicate_emails", len(repeated))
	return nil
}

// addRotation rotates the access token ring of the key port the identity provider already opened, so Kagi
// and the identity provider share one port and one configuration.
func addRotation(a *app.App, cfg Config, deps command.Deps, db *postgres.DB) error {
	signer, settings, err := readKeyPort(cfg)
	if err != nil {
		return err
	}
	rotate := command.NewRotateSigningKey(deps, signer, identitypostgres.NewStore(db), settings)
	a.AddWorker(app.NewPollingLoop("signing-key-rotation", cfg.RotationEvery, a.Logger(), rotate.Execute))
	return nil
}

func readKeyPort(cfg Config) (keys.Signer, command.RotationSettings, error) {
	signer, ring, err := kumi.ReadSigner()
	if err != nil {
		return nil, command.RotationSettings{}, err
	}
	idTokenRing, err := kumi.ReadIdTokenRing()
	if err != nil {
		return nil, command.RotationSettings{}, err
	}
	return signer, cfg.readRotationSettings(ring, idTokenRing), nil
}

// startupTask runs fn when the worker starts and retries it until it succeeds, then waits for the shutdown.
type startupTask struct {
	name   string
	logger *slog.Logger
	fn     func(context.Context) error
}

func newStartupTask(name string, logger *slog.Logger, fn func(context.Context) error) startupTask {
	return startupTask{name: name, logger: logger, fn: fn}
}

func (t startupTask) Name() string { return t.name }

func (t startupTask) Run(ctx context.Context) error {
	for {
		err := t.fn(ctx)
		if err == nil {
			<-ctx.Done()
			return nil
		}
		t.logger.ErrorContext(ctx, "startup task failed", "component", t.name, "error", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(startupRetryInterval):
		}
	}
}
