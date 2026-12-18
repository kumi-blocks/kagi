// Package identitytest has in-memory fakes of the identity ports for the unit tests.
package identitytest

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// Casdoor is a fake identity provider. Fail makes the next call of the named method fail with the error.
type Casdoor struct {
	mu        sync.Mutex
	Orgs      map[ids.UUID]domain.Organization
	Apps      map[string]domain.App
	Users     map[ids.UUID]domain.User
	Providers map[string]domain.IdentityProvider
	Certs     map[string]domain.SigningCert
	Sent      []SentMessage
	Calls     []string
	failures  map[string]error
	settings  map[ids.UUID]*tenantSettings
	// Profiles are the tenants' own profiles by tenant and name.
	Profiles map[ids.UUID]map[string]domain.TenantProfile
	// Systems are the system settings the tenants saved.
	Systems map[ids.UUID]domain.SystemSettings
	// Allowlists are the IP allowlists of the tenants.
	Allowlists map[ids.UUID]domain.IPAllowlist
	// MFAPolicies are the second factor policies of the tenants; a tenant without one requires it.
	MFAPolicies map[ids.UUID]domain.MFAPolicy
	// ScopesVersions are the catalog versions the tenants' grants were migrated to.
	ScopesVersions map[ids.UUID]int
}

var _ domain.CasdoorAdmin = (*Casdoor)(nil)

func NewCasdoor() *Casdoor {
	return &Casdoor{
		Orgs: map[ids.UUID]domain.Organization{}, Apps: map[string]domain.App{}, Users: map[ids.UUID]domain.User{},
		Providers: map[string]domain.IdentityProvider{}, Certs: map[string]domain.SigningCert{}, failures: map[string]error{},
		ScopesVersions: map[ids.UUID]int{}, MFAPolicies: map[ids.UUID]domain.MFAPolicy{}, Allowlists: map[ids.UUID]domain.IPAllowlist{}, Systems: map[ids.UUID]domain.SystemSettings{}, Profiles: map[ids.UUID]map[string]domain.TenantProfile{},
	}
}

func (c *Casdoor) Fail(method string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures[method] = err
}

func (c *Casdoor) record(method string) error {
	c.Calls = append(c.Calls, method)
	if err, ok := c.failures[method]; ok {
		delete(c.failures, method)
		return err
	}
	return nil
}

func (c *Casdoor) EnsureOrganization(_ context.Context, org domain.Organization) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("EnsureOrganization"); err != nil {
		return err
	}
	c.Orgs[org.TenantID] = org
	if org.MFALocked {
		delete(c.MFAPolicies, org.TenantID)
	}
	return nil
}

func (c *Casdoor) FindSystemSettings(_ context.Context, tenantID ids.UUID) (domain.SystemSettings, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindSystemSettings"); err != nil {
		return domain.SystemSettings{}, err
	}
	if s, ok := c.Systems[tenantID]; ok {
		return s, nil
	}
	return domain.SystemSettings{TimeZone: domain.DefaultTimeZone}, nil
}

func (c *Casdoor) SaveSystemSettings(_ context.Context, tenantID ids.UUID, settings domain.SystemSettings) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SaveSystemSettings"); err != nil {
		return err
	}
	c.Systems[tenantID] = settings
	return nil
}

func (c *Casdoor) FindIPAllowlist(_ context.Context, tenantID ids.UUID) (domain.IPAllowlist, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindIPAllowlist"); err != nil {
		return nil, err
	}
	return slices.Clone(c.Allowlists[tenantID]), nil
}

func (c *Casdoor) SaveIPAllowlist(_ context.Context, tenantID ids.UUID, allowlist domain.IPAllowlist) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SaveIPAllowlist"); err != nil {
		return err
	}
	c.Allowlists[tenantID] = slices.Clone(allowlist)
	return nil
}

func (c *Casdoor) FindMFAPolicy(_ context.Context, tenantID ids.UUID) (domain.MFAPolicy, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindMFAPolicy"); err != nil {
		return "", err
	}
	if policy, ok := c.MFAPolicies[tenantID]; ok {
		return policy, nil
	}
	return domain.MFAPolicyRequired, nil
}

func (c *Casdoor) SaveMFAPolicy(_ context.Context, tenantID ids.UUID, policy domain.MFAPolicy) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SaveMFAPolicy"); err != nil {
		return err
	}
	c.MFAPolicies[tenantID] = policy
	return nil
}

func (c *Casdoor) SetOrganizationEnabled(_ context.Context, tenantID ids.UUID, enabled bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SetOrganizationEnabled"); err != nil {
		return err
	}
	org, ok := c.Orgs[tenantID]
	if !ok {
		return errs.Newf(errs.NotFound, "organization %s not found", tenantID)
	}
	org.Enabled = enabled
	c.Orgs[tenantID] = org
	return nil
}

func (c *Casdoor) FindScopesVersion(_ context.Context, tenantID ids.UUID) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindScopesVersion"); err != nil {
		return 0, err
	}
	return c.ScopesVersions[tenantID], nil
}

func (c *Casdoor) SaveScopesVersion(_ context.Context, tenantID ids.UUID, version int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SaveScopesVersion"); err != nil {
		return err
	}
	c.ScopesVersions[tenantID] = version
	return nil
}

func (c *Casdoor) ListProfiles(_ context.Context, tenantID ids.UUID) ([]domain.TenantProfile, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("ListProfiles"); err != nil {
		return nil, err
	}
	profiles := slices.Collect(maps.Values(c.Profiles[tenantID]))
	slices.SortFunc(profiles, func(x, y domain.TenantProfile) int { return strings.Compare(x.Name, y.Name) })
	return profiles, nil
}

func (c *Casdoor) FindProfile(_ context.Context, tenantID ids.UUID, name string) (domain.TenantProfile, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindProfile"); err != nil {
		return domain.TenantProfile{}, err
	}
	p, ok := c.Profiles[tenantID][name]
	if !ok {
		return domain.TenantProfile{}, errs.Newf(errs.NotFound, "profile %s not found", name)
	}
	return p, nil
}

func (c *Casdoor) AddProfile(_ context.Context, tenantID ids.UUID, profile domain.TenantProfile) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("AddProfile"); err != nil {
		return err
	}
	if _, ok := c.Profiles[tenantID][profile.Name]; ok {
		return errs.Newf(errs.Conflict, "profile %s exists", profile.Name)
	}
	if c.Profiles[tenantID] == nil {
		c.Profiles[tenantID] = map[string]domain.TenantProfile{}
	}
	c.Profiles[tenantID][profile.Name] = profile
	return nil
}

func (c *Casdoor) UpdateProfile(_ context.Context, tenantID ids.UUID, profile domain.TenantProfile) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("UpdateProfile"); err != nil {
		return err
	}
	current, ok := c.Profiles[tenantID][profile.Name]
	if !ok {
		return errs.Newf(errs.NotFound, "profile %s not found", profile.Name)
	}
	profile.CreatedAt = current.CreatedAt
	c.Profiles[tenantID][profile.Name] = profile
	return nil
}

func (c *Casdoor) DeleteProfile(_ context.Context, tenantID ids.UUID, name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("DeleteProfile"); err != nil {
		return err
	}
	if _, ok := c.Profiles[tenantID][name]; !ok {
		return errs.Newf(errs.NotFound, "profile %s not found", name)
	}
	delete(c.Profiles[tenantID], name)
	return nil
}

func (c *Casdoor) FindApp(_ context.Context, tenantID ids.UUID, appID string) (domain.App, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindApp"); err != nil {
		return domain.App{}, err
	}
	app, ok := c.Apps[domain.BuildAppName(tenantID, appID)]
	if !ok {
		return domain.App{}, errs.Newf(errs.NotFound, "app %s not found", appID)
	}
	app.ClientSecret = ""
	return app, nil
}

func (c *Casdoor) ListApps(_ context.Context, tenantID ids.UUID) ([]domain.App, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("ListApps"); err != nil {
		return nil, err
	}
	var apps []domain.App
	for _, app := range c.Apps {
		if app.TenantID == tenantID {
			app.ClientSecret = ""
			apps = append(apps, app)
		}
	}
	return apps, nil
}

func (c *Casdoor) AddApp(_ context.Context, app domain.App) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("AddApp"); err != nil {
		return err
	}
	if _, ok := c.Apps[app.Name()]; ok {
		return errs.Newf(errs.Conflict, "app %s exists", app.AppID)
	}
	c.Apps[app.Name()] = app
	return nil
}

func (c *Casdoor) UpdateApp(_ context.Context, app domain.App) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("UpdateApp"); err != nil {
		return err
	}
	current, ok := c.Apps[app.Name()]
	if !ok {
		return errs.Newf(errs.NotFound, "app %s not found", app.AppID)
	}
	app.ClientSecret = current.ClientSecret
	c.Apps[app.Name()] = app
	return nil
}

func (c *Casdoor) DeleteApp(_ context.Context, tenantID ids.UUID, appID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("DeleteApp"); err != nil {
		return err
	}
	name := domain.BuildAppName(tenantID, appID)
	if _, ok := c.Apps[name]; !ok {
		return errs.Newf(errs.NotFound, "app %s not found", appID)
	}
	delete(c.Apps, name)
	return nil
}

func (c *Casdoor) FindUser(_ context.Context, tenantID, userID ids.UUID) (domain.User, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindUser"); err != nil {
		return domain.User{}, err
	}
	user, ok := c.Users[userID]
	if !ok || user.TenantID != tenantID {
		return domain.User{}, errs.Newf(errs.NotFound, "user %s not found", userID)
	}
	return user, nil
}

func (c *Casdoor) ListUsers(_ context.Context, tenantID ids.UUID) ([]domain.User, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("ListUsers"); err != nil {
		return nil, err
	}
	var users []domain.User
	for _, u := range c.Users {
		if u.TenantID == tenantID {
			users = append(users, u)
		}
	}
	return users, nil
}

func (c *Casdoor) AddUser(_ context.Context, user domain.User) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("AddUser"); err != nil {
		return err
	}
	for _, u := range c.Users {
		if u.TenantID == user.TenantID && u.Username == user.Username {
			return errs.Newf(errs.Conflict, "user %s exists", user.Username)
		}
	}
	user.Password = ""
	c.Users[user.ID] = user
	return nil
}

func (c *Casdoor) updateUser(method string, user domain.User, change func(*domain.User)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record(method); err != nil {
		return err
	}
	current, ok := c.Users[user.ID]
	if !ok {
		return errs.Newf(errs.NotFound, "user %s not found", user.ID)
	}
	change(&current)
	c.Users[user.ID] = current
	return nil
}

func (c *Casdoor) UpdateUserAccess(_ context.Context, user domain.User) error {
	return c.updateUser("UpdateUserAccess", user, func(u *domain.User) {
		u.Profiles, u.Scopes, u.EffectiveScopes = slices.Clone(user.Profiles), slices.Clone(user.Scopes), slices.Clone(user.EffectiveScopes)
	})
}

func (c *Casdoor) UnlockUser(_ context.Context, user domain.User) error {
	return c.updateUser("UnlockUser", user, func(u *domain.User) { u.FailedSignins = 0 })
}

func (c *Casdoor) DisableUser(_ context.Context, user domain.User) error {
	return c.updateUser("DisableUser", user, func(u *domain.User) { u.Enabled = false })
}

func (c *Casdoor) EnableUser(_ context.Context, user domain.User) error {
	return c.updateUser("EnableUser", user, func(u *domain.User) { u.Enabled = true })
}

func (c *Casdoor) SetTemporaryPassword(_ context.Context, user domain.User, _ string, expiresAt time.Time) error {
	return c.updateUser("SetTemporaryPassword", user, func(u *domain.User) { u.TemporaryPasswordExpiresAt, u.FailedSignins = expiresAt, 0 })
}

func (c *Casdoor) ResetUserMFA(_ context.Context, user domain.User) error {
	return c.updateUser("ResetUserMFA", user, func(u *domain.User) { u.MFAEnrolled = false })
}

func (c *Casdoor) FindIdentityProvider(_ context.Context, tenantID ids.UUID, name string) (domain.IdentityProvider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindIdentityProvider"); err != nil {
		return domain.IdentityProvider{}, err
	}
	p, ok := c.Providers[domain.BuildProviderKey(tenantID, name)]
	if !ok {
		return domain.IdentityProvider{}, errs.Newf(errs.NotFound, "identity provider %s not found", name)
	}
	p.ClientSecret = ""
	return p, nil
}

func (c *Casdoor) ListIdentityProviders(_ context.Context, tenantID ids.UUID) ([]domain.IdentityProvider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("ListIdentityProviders"); err != nil {
		return nil, err
	}
	var list []domain.IdentityProvider
	for _, p := range c.Providers {
		if p.TenantID == tenantID {
			p.ClientSecret = ""
			list = append(list, p)
		}
	}
	return list, nil
}

func (c *Casdoor) AddIdentityProvider(_ context.Context, provider domain.IdentityProvider) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("AddIdentityProvider"); err != nil {
		return err
	}
	if _, ok := c.Providers[provider.ProviderKey()]; ok {
		return errs.Newf(errs.Conflict, "identity provider %s exists", provider.Name)
	}
	c.Providers[provider.ProviderKey()] = provider
	return nil
}

func (c *Casdoor) UpdateIdentityProvider(_ context.Context, provider domain.IdentityProvider) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("UpdateIdentityProvider"); err != nil {
		return err
	}
	current, ok := c.Providers[provider.ProviderKey()]
	if !ok {
		return errs.Newf(errs.NotFound, "identity provider %s not found", provider.Name)
	}
	if provider.ClientSecret == "" {
		provider.ClientSecret = current.ClientSecret
	}
	c.Providers[provider.ProviderKey()] = provider
	return nil
}

func (c *Casdoor) DeleteIdentityProvider(_ context.Context, tenantID ids.UUID, name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("DeleteIdentityProvider"); err != nil {
		return err
	}
	delete(c.Providers, domain.BuildProviderKey(tenantID, name))
	return nil
}

func (c *Casdoor) FindSigningCert(_ context.Context, name string) (domain.SigningCert, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindSigningCert"); err != nil {
		return domain.SigningCert{}, err
	}
	cert, ok := c.Certs[name]
	if !ok {
		return domain.SigningCert{}, errs.Newf(errs.NotFound, "cert %s not found", name)
	}
	return cert, nil
}

func (c *Casdoor) AddSigningCert(_ context.Context, cert domain.SigningCert) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("AddSigningCert"); err != nil {
		return err
	}
	c.Certs[cert.Name] = cert
	return nil
}

func (c *Casdoor) UpdateSigningCert(_ context.Context, cert domain.SigningCert) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("UpdateSigningCert"); err != nil {
		return err
	}
	c.Certs[cert.Name] = cert
	return nil
}
