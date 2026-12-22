package query

import (
	"cmp"
	"context"
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/clock"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

var identityTracer = otel.Tracer("github.com/kumi-blocks/kagi/kagi/identity/query")

// UserView is a user with its lock computed from the tenant's lockout policy, and whether it signs in through a
// provider.
type UserView struct {
	domain.User
	Locked    bool
	Federated bool
}

type Queries struct {
	directory domain.Directory
	links     domain.FederatedIdentityRepository
	audit     domain.AuditRepository
	lockout   domain.Lockout
	clock     clock.Clock
}

func New(directory domain.Directory, links domain.FederatedIdentityRepository, audit domain.AuditRepository, lockout domain.Lockout, c clock.Clock) *Queries {
	return &Queries{directory: directory, links: links, audit: audit, lockout: lockout, clock: c}
}

func (q *Queries) GetUser(ctx context.Context, userID ids.UUID) (view UserView, err error) {
	ctx, span := startSpan(ctx, "get_user")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return UserView{}, err
	}
	user, err := q.directory.FindUser(ctx, tenantID, userID)
	if err != nil {
		return UserView{}, err
	}
	return q.BuildUserView(ctx, user)
}

func (q *Queries) BuildUserView(ctx context.Context, user domain.User) (UserView, error) {
	views := []UserView{q.ToNewUserView(user)}
	err := q.fillFederated(ctx, views)
	return views[0], err
}

// ToNewUserView is the view of a person who has no link yet.
func (q *Queries) ToNewUserView(user domain.User) UserView {
	return UserView{User: user, Locked: user.IsLocked(q.lockout, q.clock.Now())}
}

// fillFederated reads the links of all the people at once.
func (q *Queries) fillFederated(ctx context.Context, views []UserView) error {
	userIDs := make([]ids.UUID, 0, len(views))
	for _, v := range views {
		userIDs = append(userIDs, v.ID)
	}
	linked, err := q.links.ListFederatedUsers(ctx, userIDs)
	for i := range views {
		views[i].Federated = slices.Contains(linked, views[i].ID)
	}
	return err
}

// ListUsers pages the tenant's users by id; the identity provider has no cursor, so Kagi pages its list.
func (q *Queries) ListUsers(ctx context.Context, req page.Request) (result page.Page[UserView], err error) {
	ctx, span := startSpan(ctx, "list_users")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return page.Page[UserView]{}, err
	}
	users, err := q.directory.ListUsers(ctx, tenantID)
	if err != nil {
		return page.Page[UserView]{}, err
	}
	views := make([]UserView, 0, len(users))
	for _, u := range users {
		views = append(views, q.ToNewUserView(u))
	}
	result = buildPage(views, req, func(v UserView) string { return v.ID.String() })
	return result, q.fillFederated(ctx, result.Items)
}

func (q *Queries) GetApp(ctx context.Context, appID string) (app domain.App, err error) {
	ctx, span := startSpan(ctx, "get_app")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.App{}, err
	}
	app, err = q.directory.FindApp(ctx, tenantID, appID)
	if err == nil && app.Kind != domain.AppKindM2M {
		err = errs.Newf(errs.NotFound, "app %s not found", appID)
	}
	return app, err
}

func (q *Queries) ListApps(ctx context.Context, req page.Request) (result page.Page[domain.App], err error) {
	ctx, span := startSpan(ctx, "list_apps")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return page.Page[domain.App]{}, err
	}
	apps, err := q.directory.ListApps(ctx, tenantID)
	if err != nil {
		return page.Page[domain.App]{}, err
	}
	apps = slices.DeleteFunc(apps, func(a domain.App) bool { return a.Kind != domain.AppKindM2M })
	return buildPage(apps, req, func(a domain.App) string { return a.AppID }), nil
}

func (q *Queries) GetIdentityProvider(ctx context.Context, name string) (provider domain.IdentityProvider, err error) {
	ctx, span := startSpan(ctx, "get_identity_provider")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.IdentityProvider{}, err
	}
	return q.directory.FindIdentityProvider(ctx, tenantID, name)
}

func (q *Queries) ListIdentityProviders(ctx context.Context, req page.Request) (result page.Page[domain.IdentityProvider], err error) {
	ctx, span := startSpan(ctx, "list_identity_providers")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return page.Page[domain.IdentityProvider]{}, err
	}
	providers, err := q.directory.ListIdentityProviders(ctx, tenantID)
	if err != nil {
		return page.Page[domain.IdentityProvider]{}, err
	}
	return buildPage(providers, req, func(p domain.IdentityProvider) string { return p.Name }), nil
}

// ListAudit pages the tenant's audit log, newest first.
func (q *Queries) ListAudit(ctx context.Context, req page.Request) (result page.Page[domain.AuditEntry], err error) {
	ctx, span := startSpan(ctx, "list_audit")
	defer func() { endSpan(span, err) }()

	entries, err := q.audit.ListAudit(ctx, req)
	if err != nil {
		return page.Page[domain.AuditEntry]{}, err
	}
	return page.Build(entries, req, func(e domain.AuditEntry) page.Cursor { return page.Cursor{ID: e.ID} }), nil
}

// buildPage sorts the items by key and answers the page after the cursor's key.
func buildPage[T any](items []T, req page.Request, keyOf func(T) string) page.Page[T] {
	slices.SortFunc(items, func(a, b T) int { return cmp.Compare(keyOf(a), keyOf(b)) })
	if req.After != nil {
		start, _ := slices.BinarySearchFunc(items, req.After.Key, func(item T, key string) int { return cmp.Compare(keyOf(item), key) })
		for start < len(items) && keyOf(items[start]) == req.After.Key {
			start++
		}
		items = items[start:]
	}
	if len(items) > req.FetchLimit() {
		items = items[:req.FetchLimit()]
	}
	return page.Build(items, req, func(item T) page.Cursor { return page.Cursor{Key: keyOf(item)} })
}

func readTenantID(ctx context.Context) (ids.UUID, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return ids.Nil, err
	}
	return t.ID, nil
}

func startSpan(ctx context.Context, useCase string) (context.Context, trace.Span) {
	return identityTracer.Start(ctx, "query."+useCase)
}

func endSpan(span trace.Span, err error) {
	if err != nil {
		if _, isDomain := errs.As(err); isDomain {
			span.AddEvent(err.Error())
		} else {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
	}
	span.End()
}

func (q *Queries) GetMessagingProvider(ctx context.Context, channel domain.MessagingChannel) (provider domain.MessagingProvider, err error) {
	ctx, span := startSpan(ctx, "get_messaging_provider")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.MessagingProvider{}, err
	}
	return q.directory.FindMessagingProvider(ctx, tenantID, channel)
}

func (q *Queries) GetPasswordRecovery(ctx context.Context) (recovery domain.PasswordRecovery, err error) {
	ctx, span := startSpan(ctx, "get_password_recovery")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.PasswordRecovery{}, err
	}
	return q.directory.FindPasswordRecovery(ctx, tenantID)
}

func (q *Queries) GetBranding(ctx context.Context) (branding domain.Branding, err error) {
	ctx, span := startSpan(ctx, "get_branding")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.Branding{}, err
	}
	return q.directory.FindBranding(ctx, tenantID)
}

func (q *Queries) GetPasswordPolicy(ctx context.Context) (policy domain.PasswordPolicy, err error) {
	ctx, span := startSpan(ctx, "get_password_policy")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.PasswordPolicy{}, err
	}
	return q.directory.FindPasswordPolicy(ctx, tenantID)
}

func (q *Queries) GetSystemSettings(ctx context.Context) (settings domain.SystemSettings, err error) {
	ctx, span := startSpan(ctx, "get_system_settings")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.SystemSettings{}, err
	}
	return q.directory.FindSystemSettings(ctx, tenantID)
}

func (q *Queries) GetIPAllowlist(ctx context.Context) (allowlist domain.IPAllowlist, err error) {
	ctx, span := startSpan(ctx, "get_ip_allowlist")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return nil, err
	}
	return q.directory.FindIPAllowlist(ctx, tenantID)
}

func (q *Queries) GetMFAPolicy(ctx context.Context) (policy domain.MFAPolicy, err error) {
	ctx, span := startSpan(ctx, "get_mfa_policy")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return "", err
	}
	return q.directory.FindMFAPolicy(ctx, tenantID)
}

// ProfilesView are the tenant's own profiles, by name, and how many people have each profile, system ones included.
type ProfilesView struct {
	Custom     []domain.TenantProfile
	UsersCount map[string]int
}

func (q *Queries) ListProfiles(ctx context.Context) (view ProfilesView, err error) {
	ctx, span := startSpan(ctx, "list_profiles")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return ProfilesView{}, err
	}
	custom, err := q.directory.ListProfiles(ctx, tenantID)
	if err != nil {
		return ProfilesView{}, err
	}
	users, err := q.directory.ListUsers(ctx, tenantID)
	if err != nil {
		return ProfilesView{}, err
	}
	counts := map[string]int{}
	for _, u := range users {
		for _, p := range u.Profiles {
			counts[p]++
		}
	}
	return ProfilesView{Custom: custom, UsersCount: counts}, nil
}

// SignInPolicy is the tenant's SSO policy with what the console shows before it saves required: the people with the
// emergency access and how many passwords go.
type SignInPolicy struct {
	SSO              domain.SSOPolicy
	BreakGlass       []ids.UUID
	PasswordsToClear int
}

func (q *Queries) GetSignInPolicy(ctx context.Context) (policy SignInPolicy, err error) {
	ctx, span := startSpan(ctx, "get_sign_in_policy")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return SignInPolicy{}, err
	}
	if policy.SSO, err = q.directory.FindSSOPolicy(ctx, tenantID); err != nil {
		return SignInPolicy{}, err
	}
	users, err := q.directory.ListUsers(ctx, tenantID)
	if err != nil {
		return SignInPolicy{}, err
	}
	policy.BreakGlass = []ids.UUID{}
	for _, u := range users {
		if u.BreakGlass {
			policy.BreakGlass = append(policy.BreakGlass, u.ID)
		} else {
			policy.PasswordsToClear++
		}
	}
	return policy, nil
}
