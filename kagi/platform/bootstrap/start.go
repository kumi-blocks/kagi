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

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kumi-blocks/libs/kumi-auth/go/accessaudit"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-auth/go/guard"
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
	actorNamesInterval   = 5 * time.Second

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
	kumi.UseIDTokenActivationDelay(cfg.ActivationDelay)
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
	api, closeWorkers, err := addKagi(ctx, a, cfg, platform, pool)
	if err != nil {
		pool.Close()
		return nil, err
	}
	go func() {
		runErr := a.Run(ctx)
		closeWorkers()
		pool.Close()
		if runErr != nil {
			a.Logger().ErrorContext(ctx, "kagi stopped", "error", runErr)
			os.Exit(1)
		}
		os.Exit(0)
	}()
	return &Service{API: api, InstrumentHTTP: a.InstrumentHTTP}, nil
}

// addKagi adds what the run mode asks for to the app, and answers /v1, nil without the API, and what closes the workers.
func addKagi(ctx context.Context, a *app.App, cfg Config, platform ids.UUID, pool *pgxpool.Pool) (http.Handler, func(), error) {
	db := postgres.NewDB(pool, postgres.WithSchema(cfg.Schema, SchemaSuffix))
	deps, err := NewDeps(cfg, platform, identitypostgres.NewStore(db), directory.NewDirectory(cfg.SigningCert), a.Logger())
	if err != nil {
		return nil, nil, err
	}
	rotate, err := newRotateSigningKey(cfg, deps, db)
	if err == nil {
		err = rotate.EnsureCert(ctx)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("signing key: %w", err)
	}
	kumi.UseScopeRule(newScopeRule(deps))
	kumi.UseMoneyScopes(deps.Catalog.ListMoneyScopes())
	deps.SignIn = directory.NewSignIn(cfg.readIssuerHost())
	deps.Mailer = directory.NewMailer(cfg.PasswordReset.Email, cfg.PasswordReset.toEmailSettings(), platform, a.Logger())
	if deps.Logos, err = openLogoStore(ctx, cfg, a.Logger()); err != nil {
		return nil, nil, err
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
			return nil, nil, err
		}
	}
	closeWorkers := func() {}
	if a.RunMode().RunsWorker() {
		if closeWorkers, err = addWorkers(a, cfg, deps, db, platform, rotate); err != nil {
			return nil, nil, err
		}
	}
	return api, closeWorkers, nil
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
	if err = auth.CheckServices(cfg.Installation, slices.Sorted(maps.Keys(cfg.Services)), scopes.ListRules()); err != nil {
		return command.Deps{}, err
	}
	scopes = scopes.ForInstallation(cfg.Installation)
	return command.Deps{
		UoW: store, Tenants: store, Audit: store, Events: store, ActorNames: store, InitialCredentials: store, Invitations: store, Operators: store, Recoveries: store, Directory: admin, SignIns: store, Catalog: scopes,
		Domains: store, DNS: dns.NewResolver(cfg.DNSServer), FederatedIdentities: store, SSO: directory.NewSSO(cfg.readProviderRedirectURI(), cfg.IDPPrivateHosts),
		Discovery: directory.NewIssuerDiscovery(cfg.IDPPrivateHosts),
		IDs:       ids.NewGenerator(clock.System()), Clock: clock.System(), Logger: logger,
		Settings: command.Settings{
			PlatformTenantID:     platform,
			MinPasswordLength:    cfg.MinPasswordLength,
			MaxProfiles:          cfg.MaxProfiles,
			SecondOperatorOff:    cfg.SecondOperator == SecondOperatorOff,
			Lockout:              domain.Lockout{MaxFailedSignins: cfg.LockoutAttempts, Duration: cfg.LockoutDuration},
			ConsoleRedirectURIs:  cfg.ConsoleRedirectURIs,
			ConsoleJWKSURI:       cfg.ConsoleJWKSURI,
			Services:             cfg.Services,
			Installation:         cfg.Installation,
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
		ConfirmOperator:         command.NewConfirmOperator(deps),
		CreateProfile:           command.NewCreateProfile(deps),
		ReplaceProfile:          command.NewReplaceProfile(deps),
		DeleteProfile:           command.NewDeleteProfile(deps),
		UpdateMFAPolicy:         command.NewUpdateMFAPolicy(deps),
		ReplaceIPAllowlist:      command.NewReplaceIPAllowlist(deps),
		UpdateSystemSettings:    command.NewUpdateSystemSettings(deps),
		ResetUserMFA:            command.NewResetUserMFA(deps),
		CreateApp:               command.NewCreateApp(deps),
		ReplaceAppScopes:        command.NewReplaceAppScopes(deps),
		RotateAppSecret:         command.NewRotateAppSecret(deps),
		EndPreviousAppSecret:    command.NewEndPreviousAppSecret(deps),
		DeleteApp:               command.NewDeleteApp(deps),
		CreateConnection:        command.NewCreateConnection(deps),
		DeleteConnection:        command.NewDeleteConnection(deps),
		InviteFirstAdmin:        command.NewInviteFirstAdmin(deps),
		ConfirmInvitation:       command.NewConfirmInvitation(deps),
		SaveRecoveryContact:     command.NewSaveRecoveryContact(deps),
		DeleteRecoveryContact:   command.NewDeleteRecoveryContact(deps),
		StartRecovery:           command.NewStartRecovery(deps),
		CancelRecovery:          command.NewCancelRecovery(deps),
		AcceptRecovery:          command.NewAcceptRecovery(deps),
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
		Connections:             query.NewConnections(deps.Directory, deps.Catalog, deps.Settings.Services),
		FederatedIdentities:     query.NewFederatedIdentities(deps.Directory, deps.FederatedIdentities),
		Invitations:             query.NewInvitations(deps.Tenants, deps.Invitations, deps.Settings.IsPlatform, deps.Clock),
		Recoveries:              query.NewRecoveries(deps.Tenants, deps.Recoveries, deps.Directory, deps.Settings.HasRecovery, deps.Clock),
		Operators:               query.NewOperators(deps.Directory, deps.Operators, deps.Catalog, !deps.Settings.SecondOperatorOff, deps.Clock),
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
		a.Logger().Info("no Kanri: nobody applies the state of tenants", "variable", "KAGI_SERVICES")
	}
	keySet := newProcessKeySet(object.GetKumiAccessTokenJsonWebKeySet, clock.System())
	access, err := guard.New(guard.Config{Auth: cfg.readAuthConfig(), Revocation: cfg.Revocation, Brokers: cfg.KafkaBrokers}, a.Logger(), guard.WithKeySet(keySet))
	if err != nil {
		return nil, err
	}
	a.AddAPI(access)
	a.AddReadinessCheck(access.Name(), access.Ready)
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
		Verifier:     access.Verifier(), Resolver: NewTenantResolver(deps), Logger: a.Logger(), DocsMode: cfg.APIDocs,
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

func addWorkers(a *app.App, cfg Config, deps command.Deps, db *postgres.DB, platform ids.UUID, rotate *command.RotateSigningKey) (func(), error) {
	for _, w := range cfg.Workers {
		if !slices.Contains([]string{workerRelay, workerRotation}, w) {
			return nil, fmt.Errorf("KAGI_WORKERS: unknown worker %q", w)
		}
	}
	if len(cfg.KafkaBrokers) == 0 {
		return nil, errors.New("KAFKA_BROKERS is required to run the kagi workers")
	}
	a.AddWorker(newStartupTask("platform-tenant", a.Logger(), func(ctx context.Context) error {
		return prepareInstallation(ctx, cfg, deps, platform, a.Logger())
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
	a.AddWorker(app.NewPollingLoop("actor-names", actorNamesInterval, a.Logger(), command.NewPublishActorNames(deps).Execute))
	if slices.Contains(cfg.Workers, workerRotation) {
		a.AddWorker(app.NewPollingLoop("signing-key-rotation", cfg.RotationEvery, a.Logger(), rotate.Execute))
	}
	if !slices.Contains(cfg.Workers, workerRelay) {
		return func() {}, nil
	}
	return addRelay(a, cfg, db, platform)
}

func addRelay(a *app.App, cfg Config, db *postgres.DB, platform ids.UUID) (func(), error) {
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
	return producer.Close, nil
}

// prepareInstallation brings the stored state to the configuration and the catalog of this version, in the order each
// step needs of the ones before it.
func prepareInstallation(ctx context.Context, cfg Config, deps command.Deps, platform ids.UUID, logger *slog.Logger) error {
	// before the reconciliation, which reads the profiles and the scopes from the columns
	users, apps, err := directory.BackfillAccessColumns(ctx)
	if err != nil {
		return err
	}
	logger.InfoContext(ctx, "access columns backfilled", "users", users, "applications", apps)
	if err = command.NewProvisionTenant(deps).Execute(ctx, platform); err != nil {
		return err
	}
	retired, err := command.NewRetireAdminApps(deps).Execute(ctx)
	logger.InfoContext(ctx, "general admin apps retired", "apps", retired)
	if err != nil {
		return err
	}
	// before the reconciliation, which computes what each person holds from the stored grants
	grants, err := command.NewMigrateGrants(deps).Execute(ctx)
	logger.InfoContext(ctx, "stored grants follow the catalog", "grants_updated", grants)
	if err != nil {
		return err
	}
	// before the reconciliation, which takes the operator scopes nobody confirmed
	operators, err := command.NewReconcileOperators(deps).Execute(ctx)
	if err != nil {
		return err
	}
	services, err := command.NewReconcileServices(deps).Execute(ctx)
	logger.InfoContext(ctx, "services reconciled", "services_updated", services)
	if err != nil {
		return err
	}
	connections, err := command.NewReconcileConnections(deps).Execute(ctx)
	logger.InfoContext(ctx, "connections reconciled", "connections_updated", connections)
	if err != nil {
		return err
	}
	updated, err := command.NewReconcileProfiles(deps).Execute(ctx)
	logger.InfoContext(ctx, "profiles reconciled", "users_updated", updated)
	if err != nil {
		return err
	}
	consoles, err := command.NewReconcileConsoleApps(deps).Execute(ctx)
	logger.InfoContext(ctx, "console apps reconciled", "consoles_updated", consoles)
	if err != nil {
		return err
	}
	created, err := createConfiguredOperators(ctx, cfg, deps, logger)
	reportOperators(ctx, cfg, operators+created, logger)
	return err
}

// createConfiguredOperators creates the operators of the configuration that are missing: the first, and the second who
// confirms with them. It answers how many it created.
func createConfiguredOperators(ctx context.Context, cfg Config, deps command.Deps, logger *slog.Logger) (int, error) {
	created := 0
	for _, operator := range []BootstrapAdmin{cfg.BootstrapAdmin, cfg.SecondBootstrapAdmin.toAdmin()} {
		if !operator.isSet() {
			continue
		}
		isNew, err := command.NewBootstrapAdmin(deps).Execute(ctx, command.BootstrapAdminInput{Username: operator.Username, Email: operator.Email, Password: operator.Password})
		if err != nil {
			return created, err
		}
		if isNew {
			created++
			logger.InfoContext(ctx, "operator of the configuration created", "username", operator.Username)
		}
	}
	return created, nil
}

func reportOperators(ctx context.Context, cfg Config, confirmed int, logger *slog.Logger) {
	switch {
	case cfg.SecondOperator == SecondOperatorOff:
		logger.WarnContext(ctx, "the second operator is off: whoever asks for an invitation or for an operator confirms it alone", "variable", "KAGI_SECOND_OPERATOR")
	case confirmed < 2:
		logger.WarnContext(ctx, "nobody confirms what an operator asks for: the installation has fewer than two operators", "operators", confirmed, "variable", "KAGI_BOOTSTRAP_SECOND_OPERATOR_USERNAME")
	}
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

// newRotateSigningKey moves the access token ring of the key port the identity provider already opened, so Kagi
// and the identity provider share one port and one configuration.
func newRotateSigningKey(cfg Config, deps command.Deps, db *postgres.DB) (*command.RotateSigningKey, error) {
	signer, settings, err := readKeyPort(cfg)
	if err != nil {
		return nil, err
	}
	return command.NewRotateSigningKey(deps, signer, identitypostgres.NewStore(db), settings), nil
}

func readKeyPort(cfg Config) (keys.Signer, command.RotationSettings, error) {
	signer, ring, err := kumi.ReadSigner()
	if err != nil {
		return nil, command.RotationSettings{}, err
	}
	idTokenRing, err := kumi.ReadIDTokenRing()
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
